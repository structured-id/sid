// SPDX-License-Identifier: AGPL-3.0-only
//! Self-service account management of the authenticated Profile: the sites it
//! consented to and the claims each receives, and its contact phones and
//! emails. Each operation acts on the caller's own Profile only; another
//! Profile's record is not found, as one that does not exist. A keyed one
//! commits its change, audit and completion together and answers a retry
//! with what the first attempt recorded.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use prost::Message;
use sid_authn::caller::Caller;
use sid_authn::credential_enrollment::{EnrollmentError, authorize_binding, binding_fence};
use sid_authn::operation::{CommandError, Effect, KeyedCommand, OperationError};
use sid_authn::otp::{CodeDestination, Issuance, OtpCheck, OtpError, OtpPurpose, OtpService};
use sid_core::Error as SidError;
use sid_core::models::consent::{ClaimDecision, ClaimGrantChange, ClaimType as DomainClaimType};
use sid_core::models::notification::{
    CategoryPreference, NotificationCategory, NotificationChannel, NotificationPreferences,
};
use sid_core::models::profile_email::{EmailLabel, ProfileEmailId};
use sid_core::models::profile_phone::{PhoneLabel, ProfilePhoneId};
use sid_core::models::session::AuthLevel;
use sid_core::models::{
    AuditEntry, EmailSettings, InviteId, MutationContext, OperationContext, PhoneSettings,
    ProfileEmail, ProfileId, ProfilePhone, PushEndpointDigest, Session,
};
use sid_plugin::notification::WebPushSubscription;
use sid_plugin::storage::StorageBackend;
use sid_proto::keyed::account::account_service as keyed;
use sid_proto::sid::v1::{self, account as v1a};
use tracing::info;

use crate::account_push::{AccountPush, SubscribeError};
use crate::action_pages::ActionPages;
use crate::paging::{next_page, page_limit, page_offset};
use crate::wire::{FieldError, stored_id, to_timestamp, wire_id};

/// Why an account operation was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum AccountError {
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
    /// The caller has no consent for this site.
    #[error("no consent for site {0}")]
    ConsentNotFound(String),
    /// The caller's consent for this site is inactive and takes no claim
    /// changes.
    #[error("the consent for site {0} is inactive")]
    ConsentInactive(String),
    /// The caller's Profile has no such phone.
    #[error("phone {} not found", .0.0)]
    PhoneNotFound(ProfilePhoneId),
    /// The caller's Profile has no such email.
    #[error("email {} not found", .0.0)]
    EmailNotFound(ProfileEmailId),
    /// No such invitation was delivered to the caller's Profile.
    #[error("invitation {0} not found")]
    InvitationNotFound(InviteId),
    /// The caller's sign-in may not change the account's contacts now.
    #[error(transparent)]
    Authority(#[from] EnrollmentError),
    /// A contact's code was refused (its limit, the delivery backlog).
    #[error(transparent)]
    Code(#[from] OtpError),
    /// The code is wrong, expired, spent or of another contact.
    #[error("the code is not valid for this contact")]
    CodeInvalid,
    /// The contact changed or was removed since its code was sent.
    #[error("email {} changed since its code was sent", .0.0)]
    ContactChanged(ProfileEmailId),
    /// This installation is not set up for what was asked.
    #[error("{0} is not configured")]
    NotConfigured(&'static str),
}

impl From<AccountError> for Effect<AccountError> {
    fn from(e: AccountError) -> Self {
        Self::Refused(e)
    }
}

impl From<CommandError<AccountError>> for AccountError {
    fn from(e: CommandError<AccountError>) -> Self {
        e.refusal()
    }
}

impl From<FieldError> for AccountError {
    fn from(FieldError { field, reason }: FieldError) -> Self {
        Self::InvalidField { field, reason }
    }
}

/// An internal failure of `operation`: logged with its cause.
fn internal(operation: &'static str, cause: impl std::fmt::Display) -> AccountError {
    tracing::error!(operation, error = %cause, "internal failure");
    AccountError::Internal
}

/// The audit of `profile_id`'s own `action` on `target`.
fn own_ctx(profile_id: ProfileId, action: &str, target: String) -> MutationContext {
    AuditEntry::user(profile_id.to_string(), action, target).into()
}

/// The phone a request names, validated before any lookup.
fn phone_id(id: Option<&sid_ids_proto::ProfilePhoneId>) -> Result<ProfilePhoneId, AccountError> {
    Ok(ProfilePhoneId(wire_id(id, "phone_id")?.into_uuid()))
}

/// The email a request names, validated before any lookup.
fn email_id(id: Option<&sid_ids_proto::ProfileEmailId>) -> Result<ProfileEmailId, AccountError> {
    Ok(ProfileEmailId(wire_id(id, "email_id")?.into_uuid()))
}

/// The code-session target of a contact confirmation: the code is bound to
/// the caller's Profile, the contact and the exact address it is sent to,
/// and its request limit counts per contact address.
fn confirmation_target(profile_id: ProfileId, email: &ProfileEmail) -> String {
    format!("contact:{profile_id}:{}:{}", email.id.0, email.email)
}

/// An invitation another installation sent to an account here, as the account
/// is shown it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticedInvitation {
    /// What names it in this installation; its inviter's own reference is
    /// part of `open_url` only.
    pub id: InviteId,
    /// The inviting installation, as it names itself.
    pub site_name: String,
    pub application_name: Option<String>,
    /// The address at the inviting installation that opens it.
    pub open_url: String,
    /// Who invites and to what, in the application's own words.
    pub display: Option<sid_core::models::InviteDisplay>,
    pub received_at: jiff::Timestamp,
    pub expires_at: Option<jiff::Timestamp>,
}

/// The invitations other installations sent to the accounts here, kept by a
/// host that takes their notices.
#[async_trait::async_trait]
pub trait NoticedInvitations: Send + Sync {
    /// The newest `limit` of `holder`'s invitations that have not ended and
    /// were not dismissed, in one total order: time, then id, newest first.
    async fn newest(
        &self,
        holder: ProfileId,
        limit: u64,
    ) -> sid_core::Result<Vec<NoticedInvitation>>;

    /// Take `id` off `holder`'s list; `false` when it was never sent to it.
    /// One dismissed before is `true` with nothing written.
    async fn dismiss(
        &self,
        holder: ProfileId,
        id: InviteId,
        ctx: MutationContext,
    ) -> sid_core::Result<bool>;

    /// The invitation `from` names, when it was delivered here to `holder`,
    /// while it has not ended and the name or address it was sent to is the
    /// holder's. One the holder dismissed stays delivered: taking it off the
    /// list withdraws nothing.
    async fn delivered_to(
        &self,
        from: &InvitingSite,
        holder: ProfileId,
    ) -> sid_core::Result<Option<DeliveredInvitation>>;
}

/// An invitation delivered to an account here, with what it was sent to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveredInvitation {
    pub shown: NoticedInvitation,
    pub sent_to: SentTo,
}

/// What an invitation was sent to, as the account here holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SentTo {
    Username(String),
    Email(String),
}

impl SentTo {
    /// The claim that discloses it (OIDC Core 1.0 §5.1).
    pub fn claim(&self) -> &'static str {
        match self {
            Self::Username(_) => "preferred_username",
            Self::Email(_) => "email",
        }
    }

    /// The name or address itself.
    pub fn value(&self) -> &str {
        let (Self::Username(value) | Self::Email(value)) = self;
        value
    }

    /// Whether `disclosed`, a value of [`Self::claim`], is it: the same
    /// mailbox, not another address that reaches the same account.
    pub fn is(&self, disclosed: &str) -> bool {
        use sid_authn::normalize::{LoginPrincipalType, normalize_principal};
        match self {
            Self::Email(mailbox) => mailbox.eq_ignore_ascii_case(disclosed),
            Self::Username(name) => {
                match (normalize_principal(name), normalize_principal(disclosed)) {
                    (Ok(name), Ok(disclosed)) => {
                        disclosed.principal_type == LoginPrincipalType::Username
                            && name.normalized == disclosed.normalized
                    }
                    _ => false,
                }
            }
        }
    }
}

/// An invitation by its own reference at the site that sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvitingSite {
    pub organization: uuid::Uuid,
    pub site: uuid::Uuid,
    pub invitation: uuid::Uuid,
}

/// One row of the caller's list, by where it comes from.
enum Listed {
    Own(
        Box<(
            sid_core::models::ReceivedInvitation,
            sid_core::models::Invite,
        )>,
    ),
    Noticed(NoticedInvitation),
}

impl Listed {
    /// Its place in the list: time, then id.
    fn place(&self) -> (jiff::Timestamp, InviteId) {
        match self {
            Self::Own(own) => (own.0.received_at, own.0.invite_id),
            Self::Noticed(noticed) => (noticed.received_at, noticed.id),
        }
    }
}

/// The labels an inviting application gave, as the wire carries them.
pub fn display_to_proto(
    labels: sid_core::models::InviteDisplay,
) -> sid_proto::sid::v1::common::InviteDisplay {
    sid_proto::sid::v1::common::InviteDisplay {
        inviter_name: labels.inviter_name,
        destination_name: labels.destination_name,
    }
}

/// The self-service account of one installation.
pub struct Account {
    storage: Arc<dyn StorageBackend>,
    /// The shared email code verifier, used with the contact-confirmation
    /// purpose.
    codes: Arc<OtpService>,
    /// The pages received invitations open; without them none is listed.
    pages: Option<Arc<ActionPages>>,
    /// The login requirements the installation's sign-ins follow: whether a
    /// passkey counts as a second factor decides the account's established
    /// assurance.
    login_policy: Arc<dyn sid_authn::login_policy::LoginPolicySource>,
    /// What reaches the account's browsers; `None` where the installation
    /// sends no Web Push.
    push: Option<Arc<AccountPush>>,
    /// The invitations of other installations; `None` where none are taken.
    noticed: Option<Arc<dyn NoticedInvitations>>,
}

impl Account {
    /// The account over `storage`, with the installation's default login
    /// requirements until the host states its own
    /// ([`Self::with_login_policy`]).
    pub fn new(storage: Arc<dyn StorageBackend>, codes: Arc<OtpService>) -> Self {
        Self {
            storage,
            codes,
            pages: None,
            login_policy: Arc::new(sid_authn::login_policy::FixedLoginPolicy::of(
                &sid_core::models::SecurityPolicy::ce_default(),
            )),
            push: None,
            noticed: None,
        }
    }

    /// The same account, listing the invitations of other installations
    /// `noticed` keeps beside its own.
    #[must_use]
    pub fn with_noticed_invitations(
        mut self,
        noticed: Option<Arc<dyn NoticedInvitations>>,
    ) -> Self {
        self.noticed = noticed;
        self
    }

    /// The same account, its browsers subscribing to `push`.
    #[must_use]
    pub fn with_push(mut self, push: Option<Arc<AccountPush>>) -> Self {
        self.push = push;
        self
    }

    /// The same account, its received invitations opening `pages`.
    #[must_use]
    pub fn with_pages(mut self, pages: Arc<ActionPages>) -> Self {
        self.pages = Some(pages);
        self
    }

    /// Read the login requirements from `source`, the host's policy, as the
    /// installation's sign-ins do.
    pub fn with_login_policy(
        mut self,
        source: Arc<dyn sid_authn::login_policy::LoginPolicySource>,
    ) -> Self {
        self.login_policy = source;
        self
    }

    /// Refuse unless the caller's own sign-in may change the account's
    /// contacts now: not provisional, at the account's established
    /// assurance (a second factor where the account has one) and fresh, as
    /// for binding a credential. Contact proof alone never refreshes it. The
    /// sign-in as checked, whose fence a change commits under.
    async fn contact_authority(&self, caller: &Caller) -> Result<Session, AccountError> {
        caller
            .require_interactive()
            .map_err(EnrollmentError::Caller)?;
        let session = sid_core::models::SessionId::parse(&caller.session_id)
            .map_err(|_| EnrollmentError::SessionInvalid)?;
        // Whether a passkey is a second factor, by the policy in force, as
        // every sign-in judges it.
        let passkey_satisfies_mfa =
            crate::sign_in::organization_requirements(self.login_policy.as_ref())
                .await
                .map_err(|e| internal("read the login policy", e))?
                .passkey_satisfies_mfa;
        Ok(authorize_binding(
            self.storage.as_ref(),
            caller.profile_id,
            session,
            AuthLevel::Standard,
            passkey_satisfies_mfa,
        )
        .await?)
    }

    /// `profile_id`'s phone `id` as stored; not found for another profile's.
    async fn owned_phone(
        &self,
        profile_id: ProfileId,
        id: ProfilePhoneId,
    ) -> Result<ProfilePhone, AccountError> {
        self.storage
            .get_profile_phone(id)
            .await?
            .filter(|p| p.profile_id == profile_id)
            .ok_or(AccountError::PhoneNotFound(id))
    }

    /// `profile_id`'s email `id` as stored; not found for another profile's.
    async fn owned_email(
        &self,
        profile_id: ProfileId,
        id: ProfileEmailId,
    ) -> Result<ProfileEmail, AccountError> {
        self.storage
            .get_profile_email(id)
            .await?
            .filter(|e| e.profile_id == profile_id)
            .ok_or(AccountError::EmailNotFound(id))
    }

    // ── Consents ──

    /// The sites the caller consented to. A deleted client is shown by its
    /// id; a failed read is an error.
    pub async fn list_consents(
        &self,
        caller: &Caller,
    ) -> Result<v1a::ListConsentsResponse, AccountError> {
        let records = self
            .storage
            .list_consents_by_profile(caller.profile_id)
            .await?;
        let client_ids: HashSet<&str> = records.iter().map(|r| r.client_id.as_str()).collect();
        let mut client_info: HashMap<String, (String, Option<String>)> = HashMap::new();
        for cid in client_ids {
            if let Some(client) = self.storage.get_oauth2_client(cid).await? {
                client_info.insert(cid.to_string(), (client.client_name, client.logo_uri));
            }
        }
        let consents = records
            .into_iter()
            .map(|r| {
                let count = |kind: DomainClaimType| {
                    r.grants
                        .iter()
                        .filter(|g| g.claim_type == kind && g.is_active())
                        .count() as i32
                };
                let (site_name, site_favicon) = client_info
                    .get(&r.client_id)
                    .map(|(name, favicon)| (name.clone(), favicon.clone()))
                    .unwrap_or_else(|| (r.client_id.clone(), None));
                v1a::ConsentInfo {
                    site_id: r.client_id.clone(),
                    site_name,
                    site_favicon,
                    status: consent_status(r.status.is_active()),
                    connected_at: Some(prost_types::Timestamp {
                        seconds: r.consented_at.as_second(),
                        nanos: 0,
                    }),
                    claims_mandatory: count(DomainClaimType::Data),
                    claims_optional: count(DomainClaimType::Attestation),
                    last_sync: None,
                }
            })
            .collect();
        Ok(v1a::ListConsentsResponse { consents })
    }

    /// One consent with each claim's state and a masked preview of the
    /// value it shares.
    pub async fn consent_detail(
        &self,
        caller: &Caller,
        req: v1a::GetConsentDetailRequest,
    ) -> Result<v1a::GetConsentDetailResponse, AccountError> {
        let profile_id = caller.profile_id;
        let site_id = req.site_id;
        if site_id.is_empty() {
            return Err(AccountError::MissingField("site_id"));
        }
        let record = self
            .storage
            .get_consent_by_client(profile_id, &site_id)
            .await?
            .ok_or_else(|| AccountError::ConsentNotFound(site_id.clone()))?;
        let claims: Vec<v1a::ClaimConsent> = record
            .grants
            .iter()
            .map(|g| v1a::ClaimConsent {
                claim_name: g.claim_name.clone(),
                claim_type: match g.claim_type {
                    DomainClaimType::Data => v1a::ClaimType::Mandatory.into(),
                    DomainClaimType::Attestation => v1a::ClaimType::Optional.into(),
                },
                current_status: if g.is_active() {
                    v1a::ClaimConsentStatus::Granted.into()
                } else {
                    v1a::ClaimConsentStatus::Denied.into()
                },
                // The value the client was given, masked: the approved
                // disclosure, never the Profile's current value. An
                // attestation and a claim without an approved value have
                // nothing to preview.
                value_preview: match (g.claim_type, &g.disclosed) {
                    (DomainClaimType::Data, Some(disclosed)) if !disclosed.value.is_empty() => {
                        mask_claim_value(&g.claim_name, &disclosed.value)
                    }
                    _ => String::new(),
                },
                last_propagated: None,
            })
            .collect();
        // A deleted client is shown by its id; a failed read is an error.
        let (site_name, site_favicon) =
            match self.storage.get_oauth2_client(&record.client_id).await? {
                Some(client) => (client.client_name, client.logo_uri),
                None => (record.client_id.clone(), None),
            };
        let of_type = |kind: v1a::ClaimType| {
            claims
                .iter()
                .filter(|c| c.claim_type == i32::from(kind))
                .count() as i32
        };
        let site_info = v1a::ConsentInfo {
            site_id: record.client_id.clone(),
            site_name,
            site_favicon,
            status: consent_status(record.status.is_active()),
            connected_at: Some(prost_types::Timestamp {
                seconds: record.consented_at.as_second(),
                nanos: 0,
            }),
            claims_mandatory: of_type(v1a::ClaimType::Mandatory),
            claims_optional: of_type(v1a::ClaimType::Optional),
            last_sync: None,
        };
        Ok(v1a::GetConsentDetailResponse {
            site_info: Some(site_info),
            claims,
        })
    }

    /// Grant or revoke one claim of a consent. A retry of a completed
    /// decision answers as it did, and never applies it again over a later
    /// decision on the same claim.
    pub async fn update_claim_consent(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: v1a::UpdateClaimConsentRequest,
    ) -> Result<(), AccountError> {
        if req.site_id.is_empty() {
            return Err(AccountError::MissingField("site_id"));
        }
        if req.claim_name.is_empty() {
            return Err(AccountError::MissingField("claim_name"));
        }
        let profile_id = caller.profile_id;
        let command =
            KeyedCommand::by_profile::<keyed::UpdateClaimConsent>(profile_id, operation, &req);
        command
            .execute(&*self.storage, || async {
                self.decide_claim(profile_id, &command, &req).await
            })
            .await
            .map_err(CommandError::refusal)
    }

    /// Apply one claim decision of `profile_id`'s consent under `command`.
    async fn decide_claim(
        &self,
        profile_id: ProfileId,
        command: &KeyedCommand,
        req: &v1a::UpdateClaimConsentRequest,
    ) -> Result<(), Effect<AccountError>> {
        let record = self
            .storage
            .get_consent_by_client(profile_id, &req.site_id)
            .await?
            .ok_or_else(|| AccountError::ConsentNotFound(req.site_id.clone()))?;
        // A claim granted again keeps what it was shared as.
        let decision = if req.grant {
            ClaimDecision::Grant(
                record
                    .grants
                    .iter()
                    .find(|g| g.claim_name == req.claim_name)
                    .map_or(DomainClaimType::Data, |g| g.claim_type),
            )
        } else {
            ClaimDecision::Revoke
        };
        // The event is owed by the same commit that changes the consent; a
        // decision already in effect commits only its completion.
        let event_type = if req.grant {
            sid_core::models::event::event_types::CONSENT_GRANTED
        } else {
            sid_core::models::event::event_types::CONSENT_REVOKED
        };
        let event = sid_core::models::event::Event::new("sid-account", event_type)
            .with_subject(format!("profile/{profile_id}"))
            .with_data(serde_json::json!({
                "profile_id": profile_id.to_string(),
                "site_id": req.site_id,
                "claim_name": req.claim_name,
            }));
        let action = if req.grant {
            "consent.claim_granted"
        } else {
            "consent.claim_revoked"
        };
        let ctx = own_ctx(
            profile_id,
            action,
            format!("{}:{}", req.site_id, req.claim_name),
        )
        .with_work(event.relay())
        .with_operation(command.completion(().encode_to_vec()));
        match self
            .storage
            .change_claim_grant(record.id, &req.claim_name, decision, ctx)
            .await?
        {
            ClaimGrantChange::Changed => {}
            // Already as asked: nothing changed, nothing announced.
            ClaimGrantChange::Unchanged => return Ok(()),
            ClaimGrantChange::ConsentNotActive => {
                return Err(AccountError::ConsentInactive(req.site_id.clone()).into());
            }
        }
        info!(
            "Consent claim {} {} for profile {} site {}",
            req.claim_name,
            if req.grant { "granted" } else { "revoked" },
            profile_id,
            req.site_id
        );
        Ok(())
    }

    /// A page of the invitations delivered to `holder`, this installation's
    /// and others', newest first. Both sources share one order, so the rows
    /// before a page's end are among the newest of each.
    async fn listed_invitations(
        &self,
        holder: ProfileId,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<Listed>, AccountError> {
        let own = |listed: Vec<_>| listed.into_iter().map(|row| Listed::Own(Box::new(row)));
        let Some(noticed) = &self.noticed else {
            let page = self
                .storage
                .list_received_invitations(holder, offset, limit)
                .await?;
            return Ok(own(page).collect());
        };
        let end = offset
            .checked_add(limit)
            .filter(|end| i64::try_from(*end).is_ok())
            .ok_or_else(|| AccountError::InvalidField {
                field: "page_token",
                reason: "past the end of any list".into(),
            })?;
        let mut rows: Vec<Listed> = noticed
            .newest(holder, end)
            .await?
            .into_iter()
            .map(Listed::Noticed)
            .collect();
        rows.extend(own(self
            .storage
            .list_received_invitations(holder, 0, end)
            .await?));
        rows.sort_by_key(|row| std::cmp::Reverse(row.place()));
        Ok(rows
            .into_iter()
            .skip(usize::try_from(offset).unwrap_or(usize::MAX))
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .collect())
    }

    /// The invitations delivered to the caller that it can still accept,
    /// newest first. One whose page no longer receives it is left out of its
    /// page of the listing.
    pub async fn received_invitations(
        &self,
        caller: &Caller,
        req: v1a::ListReceivedInvitationsRequest,
    ) -> Result<v1a::ListReceivedInvitationsResponse, AccountError> {
        let offset = page_offset(&req.page_token)?;
        let limit = page_limit(req.page_size);
        let page = self
            .listed_invitations(caller.profile_id, offset, limit)
            .await?;
        let next_page_token = next_page(offset, limit, page.len());
        if page.is_empty() {
            return Ok(v1a::ListReceivedInvitationsResponse::default());
        }
        let site_name = self
            .storage
            .web_settings()
            .await?
            .and_then(|settings| settings.site_name)
            .unwrap_or_default();
        let mut names: HashMap<_, String> = HashMap::new();
        let mut invitations = Vec::with_capacity(page.len());
        for row in page {
            let (received, invite) = match row {
                Listed::Own(own) => *own,
                Listed::Noticed(noticed) => {
                    invitations.push(v1a::ReceivedInvitation {
                        invite_id: Some(noticed.id.into()),
                        site_name: noticed.site_name,
                        application_name: noticed.application_name.unwrap_or_default(),
                        open_url: noticed.open_url,
                        received_at: Some(to_timestamp(noticed.received_at)),
                        expires_at: noticed.expires_at.map(to_timestamp),
                        display: noticed.display.map(display_to_proto),
                    });
                    continue;
                }
            };
            let link = match &self.pages {
                Some(pages) => pages.invite_link(&invite).await?,
                None => None,
            };
            let Some(link) = link else { continue };
            let application_name = match invite.page.as_ref().and_then(|page| page.application()) {
                None => String::new(),
                Some(id) => match names.entry(id) {
                    Entry::Occupied(known) => known.get().clone(),
                    Entry::Vacant(unread) => {
                        let application = self.storage.get_application(id).await?;
                        unread
                            .insert(application.map(|a| a.name).unwrap_or_default())
                            .clone()
                    }
                },
            };
            invitations.push(v1a::ReceivedInvitation {
                invite_id: Some(invite.id.into()),
                site_name: site_name.clone(),
                application_name,
                open_url: link.into(),
                received_at: Some(to_timestamp(received.received_at)),
                expires_at: invite.expires_at.map(to_timestamp),
                display: invite.display.map(display_to_proto),
            });
        }
        Ok(v1a::ListReceivedInvitationsResponse {
            invitations,
            next_page_token,
        })
    }

    /// Take one invitation off the caller's list; the invitation itself
    /// stays as it is at its inviter.
    pub async fn dismiss_received_invitation(
        &self,
        caller: &Caller,
        req: v1a::DismissReceivedInvitationRequest,
    ) -> Result<(), AccountError> {
        let id: InviteId = wire_id(req.invite_id.as_ref(), "invite_id")?;
        let ctx = || own_ctx(caller.profile_id, "invite.dismissed", id.to_string());
        if self
            .storage
            .dismiss_received_invitation(caller.profile_id, id, ctx())
            .await?
        {
            return Ok(());
        }
        if let Some(noticed) = &self.noticed
            && noticed.dismiss(caller.profile_id, id, ctx()).await?
        {
            return Ok(());
        }
        Err(AccountError::InvitationNotFound(id))
    }

    // ── Notifications ──

    /// The caller's notification preferences in force.
    pub async fn notification_preferences(
        &self,
        caller: &Caller,
    ) -> Result<v1a::NotificationPreferences, AccountError> {
        let stored = self
            .storage
            .get_notification_preferences(caller.profile_id)
            .await?;
        Ok(preferences_to_proto(&NotificationPreferences::in_force(
            caller.profile_id,
            stored,
        )))
    }

    /// Replace the caller's choice for each category the request names; the
    /// others stay as they are. A retry of a completed change answers as it
    /// did.
    pub async fn update_notification_preferences(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: v1a::UpdateNotificationPreferencesRequest,
    ) -> Result<v1a::NotificationPreferences, AccountError> {
        let chosen = chosen_categories(&req.categories)?;
        let profile_id = caller.profile_id;
        let command = KeyedCommand::by_profile::<keyed::UpdateNotificationPreferences>(
            profile_id, operation, &req,
        );
        command
            .execute(&*self.storage, || async {
                // Another change saved meanwhile is read again and kept: each
                // round that saves nothing is one some other change saved in.
                loop {
                    let stored = self
                        .storage
                        .get_notification_preferences(profile_id)
                        .await?;
                    let mut preferences =
                        NotificationPreferences::in_force(profile_id, stored.clone());
                    for category in &chosen {
                        preferences.choose(category.clone());
                    }
                    preferences.updated_at = jiff::Timestamp::now();
                    let view = preferences_to_proto(&preferences);
                    let ctx = own_ctx(
                        profile_id,
                        "notifications.preferences_changed",
                        profile_id.to_string(),
                    )
                    .with_operation(command.completion(view.encode_to_vec()));
                    if self
                        .storage
                        .save_notification_preferences(&preferences, stored.as_ref(), ctx)
                        .await?
                    {
                        return Ok(view);
                    }
                }
            })
            .await
            .map_err(CommandError::refusal)
    }

    /// Whether the installation sends Web Push, and whether the caller's
    /// notifications reach the browser asking.
    pub async fn push_status(
        &self,
        caller: &Caller,
        req: v1a::GetPushStatusRequest,
    ) -> Result<v1a::PushStatus, AccountError> {
        let Some(push) = &self.push else {
            return Ok(v1a::PushStatus::default());
        };
        let subscribed = !req.endpoint.is_empty() && {
            let endpoint = PushEndpointDigest::of(&req.endpoint);
            self.storage
                .list_push_subscriptions(caller.profile_id)
                .await?
                .iter()
                .any(|held| held.endpoint == endpoint)
        };
        Ok(v1a::PushStatus {
            application_server_key: push.application_server_key().to_vec(),
            subscribed,
        })
    }

    /// Have the caller's notifications reach the browser asking.
    pub async fn set_push_subscription(
        &self,
        caller: &Caller,
        req: v1a::SetPushSubscriptionRequest,
    ) -> Result<(), AccountError> {
        let given = req
            .subscription
            .ok_or(AccountError::MissingField("subscription"))?;
        let push = self
            .push
            .as_ref()
            .ok_or(AccountError::NotConfigured("web_push"))?;
        let session = sid_core::models::SessionId::parse(&caller.session_id)
            .map_err(|_| EnrollmentError::SessionInvalid)?;
        let subscription = WebPushSubscription {
            endpoint: given.endpoint,
            p256dh: given.p256dh,
            auth: given.auth,
        };
        push.subscribe(caller.profile_id, session, &subscription)
            .await
            .map_err(|e| match e {
                SubscribeError::Unusable(e) => AccountError::InvalidField {
                    field: "subscription",
                    reason: e.to_string(),
                },
                SubscribeError::SessionEnded => EnrollmentError::SessionInvalid.into(),
                SubscribeError::Sealing(e) => internal("seal a push subscription", e),
                SubscribeError::Store(e) => e.into(),
            })
    }

    /// Send the browser the request names nothing more.
    pub async fn remove_push_subscription(
        &self,
        caller: &Caller,
        req: v1a::RemovePushSubscriptionRequest,
    ) -> Result<(), AccountError> {
        if req.endpoint.is_empty() {
            return Err(AccountError::MissingField("endpoint"));
        }
        let endpoint = PushEndpointDigest::of(&req.endpoint);
        let ctx = own_ctx(
            caller.profile_id,
            "push.unsubscribed",
            caller.session_id.clone(),
        );
        // One the caller does not hold is as good as removed.
        self.storage
            .remove_push_subscription(caller.profile_id, endpoint, ctx)
            .await?;
        Ok(())
    }

    /// Remove the caller's consent for a site. A retry of a completed
    /// disconnect answers as it did.
    pub async fn disconnect_site(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: v1a::DisconnectSiteRequest,
    ) -> Result<(), AccountError> {
        if req.site_id.is_empty() {
            return Err(AccountError::MissingField("site_id"));
        }
        let profile_id = caller.profile_id;
        let command =
            KeyedCommand::by_profile::<keyed::DisconnectSite>(profile_id, operation, &req);
        command
            .execute(&*self.storage, || async {
                let site_id = &req.site_id;
                let record = self
                    .storage
                    .get_consent_by_client(profile_id, site_id)
                    .await?
                    .ok_or_else(|| AccountError::ConsentNotFound(site_id.clone()))?;
                let event = sid_core::models::event::Event::new(
                    "sid-account",
                    sid_core::models::event::event_types::CONSENT_REVOKED,
                )
                .with_subject(format!("profile/{profile_id}"))
                .with_data(serde_json::json!({
                    "profile_id": profile_id.to_string(),
                    "site_id": site_id,
                    "disconnect": true,
                }));
                let ctx = own_ctx(profile_id, "consent.site_disconnected", site_id.clone())
                    .with_work(event.relay())
                    .with_operation(command.completion(().encode_to_vec()));
                if !self.storage.delete_consent(record.id, ctx).await? {
                    // Disconnected meanwhile: that disconnect announced it.
                    return Err(AccountError::ConsentNotFound(site_id.clone()).into());
                }
                info!("Site {} disconnected for profile {}", site_id, profile_id);
                Ok(())
            })
            .await
            .map_err(CommandError::refusal)
    }

    // ── Phones ──

    /// Add a phone. A retry of a completed addition answers with the phone it
    /// added and adds no second one.
    pub async fn add_phone(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: v1a::AddPhoneRequest,
    ) -> Result<v1::ProfilePhone, AccountError> {
        if req.e164 == 0 {
            return Err(AccountError::MissingField("e164"));
        }
        let profile_id = caller.profile_id;
        let command = KeyedCommand::by_profile::<keyed::AddPhone>(profile_id, operation, &req);
        command
            .execute(&*self.storage, || async {
                let now = jiff::Timestamp::now();
                let phone = ProfilePhone {
                    id: ProfilePhoneId::new(),
                    profile_id,
                    e164: req.e164,
                    extension: req.extension,
                    label: phone_label(req.label),
                    custom_label: req.custom_label.clone().filter(|s| !s.is_empty()),
                    is_primary: req.is_primary,
                    can_receive_sms: req.can_receive_sms,
                    can_receive_fax: req.can_receive_fax,
                    can_receive_voice: req.can_receive_voice,
                    verified: false,
                    verified_at: None,
                    created_at: now,
                    updated_at: now,
                };
                let view = phone_to_proto(&phone)?;
                // A primary phone takes the flag from the current one in the
                // same write.
                let ctx = own_ctx(profile_id, "phone.added", phone.id.0.to_string())
                    .with_operation(command.completion(view.encode_to_vec()));
                self.storage.create_profile_phone(&phone, ctx).await?;
                info!("Phone {} added for profile {}", phone.id.0, profile_id);
                Ok(view)
            })
            .await
            .map_err(CommandError::refusal)
    }

    /// Remove one of the caller's phones. A retry of a completed removal
    /// answers as it did.
    pub async fn remove_phone(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: v1a::RemovePhoneRequest,
    ) -> Result<(), AccountError> {
        let phone_id = phone_id(req.phone_id.as_ref())?;
        let profile_id = caller.profile_id;
        let command = KeyedCommand::by_profile::<keyed::RemovePhone>(profile_id, operation, &req);
        command
            .execute(&*self.storage, || async {
                self.owned_phone(profile_id, phone_id).await?;
                let ctx = own_ctx(profile_id, "phone.removed", phone_id.0.to_string())
                    .with_operation(command.completion(().encode_to_vec()));
                self.storage.delete_profile_phone(phone_id, ctx).await?;
                Ok(())
            })
            .await
            .map_err(CommandError::refusal)
    }

    /// Change the settings given of one of the caller's phones: the number,
    /// its verification and the primary flag stay as stored. A retry answers
    /// with the phone as that edit's commit left it, and never writes it
    /// again over a later edit.
    pub async fn update_phone(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: v1a::UpdatePhoneRequest,
    ) -> Result<v1::ProfilePhone, AccountError> {
        let phone_id = phone_id(req.phone_id.as_ref())?;
        let profile_id = caller.profile_id;
        let settings = PhoneSettings {
            label: req.label.map(phone_label),
            custom_label: req
                .custom_label
                .clone()
                .map(|s| Some(s).filter(|s| !s.is_empty())),
            can_receive_sms: req.can_receive_sms,
            can_receive_fax: req.can_receive_fax,
            can_receive_voice: req.can_receive_voice,
        };
        let command = KeyedCommand::by_profile::<keyed::UpdatePhone>(profile_id, operation, &req);
        let phone: ProfilePhone = command
            .execute_recorded(&*self.storage, || async {
                let ctx = own_ctx(profile_id, "phone.updated", phone_id.0.to_string())
                    .with_operation(command.effect_completion());
                if !self
                    .storage
                    .update_profile_phone_settings(
                        profile_id,
                        phone_id,
                        &settings,
                        jiff::Timestamp::now(),
                        ctx,
                    )
                    .await?
                {
                    return Err(AccountError::PhoneNotFound(phone_id).into());
                }
                Ok(command.recorded_effect(&*self.storage).await?)
            })
            .await
            .map_err(CommandError::refusal)?;
        phone_to_proto(&phone)
    }

    /// Make one of the caller's phones the primary one; the flag moves from
    /// the current primary in one write. A retry answers with the phone as
    /// that move's commit left it, and never moves the flag back over a
    /// later move.
    pub async fn set_primary_phone(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: v1a::SetPrimaryPhoneRequest,
    ) -> Result<v1::ProfilePhone, AccountError> {
        let phone_id = phone_id(req.phone_id.as_ref())?;
        let profile_id = caller.profile_id;
        let command =
            KeyedCommand::by_profile::<keyed::SetPrimaryPhone>(profile_id, operation, &req);
        let phone: ProfilePhone = command
            .execute_recorded(&*self.storage, || async {
                let ctx = own_ctx(profile_id, "phone.primary_set", phone_id.0.to_string())
                    .with_operation(command.effect_completion());
                if !self
                    .storage
                    .set_primary_profile_phone(profile_id, phone_id, jiff::Timestamp::now(), ctx)
                    .await?
                {
                    return Err(AccountError::PhoneNotFound(phone_id).into());
                }
                Ok(command.recorded_effect(&*self.storage).await?)
            })
            .await
            .map_err(CommandError::refusal)?;
        phone_to_proto(&phone)
    }

    pub async fn list_phones(
        &self,
        caller: &Caller,
    ) -> Result<v1a::ListPhonesResponse, AccountError> {
        let phones = self.storage.list_profile_phones(caller.profile_id).await?;
        Ok(v1a::ListPhonesResponse {
            phones: phones
                .iter()
                .map(phone_to_proto)
                .collect::<Result<_, _>>()?,
        })
    }

    // ── Emails ──

    /// Add a contact email. It keeps the spelling given (its delivery
    /// address); only an invalid mailbox is refused, and nothing is folded.
    /// A retry of a completed addition answers with the email it added and
    /// adds no second one.
    pub async fn add_email(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: v1a::AddEmailRequest,
    ) -> Result<v1::ProfileEmail, AccountError> {
        if req.email.is_empty() {
            return Err(AccountError::MissingField("email"));
        }
        let address =
            sid_authn::email::parse(req.email.trim(), &sid_authn::email::EmailPolicy::LOCAL)
                .map_err(|e| AccountError::InvalidField {
                    field: "email",
                    reason: e.to_string(),
                })?
                .delivery;
        let profile_id = caller.profile_id;
        let command = KeyedCommand::by_profile::<keyed::AddEmail>(profile_id, operation, &req);
        command
            .execute(&*self.storage, || async {
                let now = jiff::Timestamp::now();
                let email = ProfileEmail {
                    id: ProfileEmailId::new(),
                    profile_id,
                    email: address.clone(),
                    label: email_label(req.label),
                    custom_label: req.custom_label.clone().filter(|s| !s.is_empty()),
                    is_primary: req.is_primary,
                    verified: false,
                    verified_at: None,
                    code_confirmed_at: None,
                    created_at: now,
                    updated_at: now,
                };
                let view = email_to_proto(&email)?;
                // A primary email takes the flag from the current one in the
                // same write.
                let ctx = own_ctx(profile_id, "email.added", email.id.0.to_string())
                    .with_operation(command.completion(view.encode_to_vec()));
                self.storage.create_profile_email(&email, ctx).await?;
                info!("Email {} added for profile {}", email.id.0, profile_id);
                Ok(view)
            })
            .await
            .map_err(CommandError::refusal)
    }

    /// Remove one of the caller's emails. A retry of a completed removal
    /// answers as it did.
    pub async fn remove_email(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: v1a::RemoveEmailRequest,
    ) -> Result<(), AccountError> {
        let email_id = email_id(req.email_id.as_ref())?;
        let profile_id = caller.profile_id;
        let command = KeyedCommand::by_profile::<keyed::RemoveEmail>(profile_id, operation, &req);
        command
            .execute(&*self.storage, || async {
                self.owned_email(profile_id, email_id).await?;
                let ctx = own_ctx(profile_id, "email.removed", email_id.0.to_string())
                    .with_operation(command.completion(().encode_to_vec()));
                self.storage.delete_profile_email(email_id, ctx).await?;
                Ok(())
            })
            .await
            .map_err(CommandError::refusal)
    }

    /// Change the label of one of the caller's emails: the address, its
    /// verification and the primary flag stay as stored. A retry answers
    /// with the email as that edit's commit left it.
    pub async fn update_email(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: v1a::UpdateEmailRequest,
    ) -> Result<v1::ProfileEmail, AccountError> {
        let email_id = email_id(req.email_id.as_ref())?;
        let profile_id = caller.profile_id;
        let settings = EmailSettings {
            label: req.label.map(email_label),
            custom_label: req
                .custom_label
                .clone()
                .map(|s| Some(s).filter(|s| !s.is_empty())),
        };
        let command = KeyedCommand::by_profile::<keyed::UpdateEmail>(profile_id, operation, &req);
        let email: ProfileEmail = command
            .execute_recorded(&*self.storage, || async {
                let ctx = own_ctx(profile_id, "email.updated", email_id.0.to_string())
                    .with_operation(command.effect_completion());
                if !self
                    .storage
                    .update_profile_email_settings(
                        profile_id,
                        email_id,
                        &settings,
                        jiff::Timestamp::now(),
                        ctx,
                    )
                    .await?
                {
                    return Err(AccountError::EmailNotFound(email_id).into());
                }
                Ok(command.recorded_effect(&*self.storage).await?)
            })
            .await
            .map_err(CommandError::refusal)?;
        email_to_proto(&email)
    }

    /// Make one of the caller's emails the primary one, in one write with
    /// the current primary's flag.
    pub async fn set_primary_email(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: v1a::SetPrimaryEmailRequest,
    ) -> Result<v1::ProfileEmail, AccountError> {
        let email_id = email_id(req.email_id.as_ref())?;
        let profile_id = caller.profile_id;
        let command =
            KeyedCommand::by_profile::<keyed::SetPrimaryEmail>(profile_id, operation, &req);
        let email: ProfileEmail = command
            .execute_recorded(&*self.storage, || async {
                let ctx = own_ctx(profile_id, "email.primary_set", email_id.0.to_string())
                    .with_operation(command.effect_completion());
                if !self
                    .storage
                    .set_primary_profile_email(profile_id, email_id, jiff::Timestamp::now(), ctx)
                    .await?
                {
                    return Err(AccountError::EmailNotFound(email_id).into());
                }
                Ok(command.recorded_effect(&*self.storage).await?)
            })
            .await
            .map_err(CommandError::refusal)?;
        email_to_proto(&email)
    }

    /// Send a single-use code to one of the caller's own contacts, bound to
    /// that contact and the address it holds now. Refused unless the
    /// caller's sign-in may change the account's contacts now. A retry with
    /// the same key answers the code request the first attempt made.
    pub async fn request_email_contact_code(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: v1a::RequestEmailContactCodeRequest,
    ) -> Result<v1a::RequestEmailContactCodeResponse, AccountError> {
        let email_id = email_id(req.email_id.as_ref())?;
        let profile_id = caller.profile_id;
        let signed_in = self.contact_authority(caller).await?;
        let command =
            KeyedCommand::by_profile::<keyed::RequestEmailContactCode>(profile_id, operation, &req);
        // Every attempt of this command names one code session, bound before
        // any code or email exists.
        let session = command
            .resource_id(&*self.storage)
            .await
            .map_err(AccountError::Operation)?;
        let answer = |requested: &sid_authn::otp::OtpRequestResult| {
            sid_ids::OtpSessionId::from_uuid(requested.session_id)
                .map(|id| v1a::RequestEmailContactCodeResponse {
                    otp_session_id: Some(id.into()),
                    expires_in_seconds: requested.expires_in_seconds,
                    code_length: requested.code_length,
                })
                .map_err(|e| internal("email code session id", e))
        };
        command
            .execute(&*self.storage, || async {
                let email = self.owned_email(profile_id, email_id).await?;
                let mut response = None;
                // The session, its count, its email, this command's result
                // and its audit commit together: one code for the command,
                // whose record answers every later attempt.
                // The local contact's target names its address, so the
                // target is also the limit's key.
                let target = confirmation_target(profile_id, &email);
                let issued = self
                    .codes
                    .request_otp_recorded(
                        OtpPurpose::ContactConfirmation,
                        session,
                        &target,
                        &target,
                        CodeDestination::Email(&email.email),
                        |requested| {
                            let answered = answer(requested);
                            let result = answered
                                .as_ref()
                                .map(Message::encode_to_vec)
                                .unwrap_or_default();
                            response = Some(answered);
                            own_ctx(
                                profile_id,
                                "email.confirmation_code_requested",
                                email_id.0.to_string(),
                            )
                            .fenced_by(binding_fence(&signed_in))
                            .with_operation(command.completion(result))
                        },
                    )
                    .await;
                match issued {
                    Ok(Issuance::Issued(_)) => {
                        info!("Confirmation code requested for email {}", email_id.0);
                        Ok(response
                            .ok_or_else(|| internal("email code request", "no answer"))??)
                    }
                    // Another attempt stored the command's session with its
                    // record, which answers this one.
                    Ok(Issuance::Held) => {
                        Err(AccountError::Operation(OperationError::OutcomeUnknown).into())
                    }
                    Err(OtpError::Store(e)) => Err(Effect::Store(e)),
                    Err(other) => Err(AccountError::Code(other).into()),
                }
            })
            .await
            .map_err(CommandError::refusal)
    }

    /// Confirm one of the caller's own contacts with the code its mailbox
    /// returned: verified, and confirmed by that code at the time it was
    /// accepted, in one audited write that also spends the code: a
    /// confirmation that does not commit leaves its code usable. The code
    /// binds the contact and the address it was sent to; a contact changed
    /// or removed since is not confirmed. A retry with the same key answers
    /// the contact as that confirmation left it, its time unmoved.
    pub async fn confirm_email_contact_code(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: v1a::ConfirmEmailContactCodeRequest,
    ) -> Result<v1::ProfileEmail, AccountError> {
        let email_id = email_id(req.email_id.as_ref())?;
        let session = wire_id(req.otp_session_id.as_ref(), "otp_session_id")?.into_uuid();
        if req.code.is_empty() {
            return Err(AccountError::MissingField("code"));
        }
        let profile_id = caller.profile_id;
        let signed_in = self.contact_authority(caller).await?;
        let command =
            KeyedCommand::by_profile::<keyed::ConfirmEmailContactCode>(profile_id, operation, &req);
        let email: ProfileEmail = command
            .execute_recorded(&*self.storage, || async {
                let (target, consumption) = match self
                    .codes
                    .check_otp(OtpPurpose::ContactConfirmation, &session, &req.code)
                    .await
                    .map_err(AccountError::from)?
                {
                    OtpCheck::Accepted {
                        target,
                        consumption,
                    } => (target, consumption),
                    OtpCheck::Refused(_) => return Err(AccountError::CodeInvalid.into()),
                };
                let accepted_at = jiff::Timestamp::now();
                // The code names the contact and the exact address it went
                // to: a code of another contact confirms nothing here.
                let prefix = format!("contact:{profile_id}:{}:", email_id.0);
                let Some(address) = target.strip_prefix(&prefix) else {
                    return Err(AccountError::CodeInvalid.into());
                };
                // The code is spent by this commit alone: one that writes
                // nothing leaves it usable, and of two confirmations with
                // it one commits.
                let ctx = own_ctx(profile_id, "email.confirmed", email_id.0.to_string())
                    .fenced_by(binding_fence(&signed_in))
                    .with_operation(command.effect_completion())
                    .consuming(consumption);
                match self
                    .storage
                    .confirm_profile_email_by_code(profile_id, email_id, address, accepted_at, ctx)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => return Err(AccountError::ContactChanged(email_id).into()),
                    // Spent or ended meanwhile by another confirmation.
                    Err(SidError::Expired(_)) => return Err(AccountError::CodeInvalid.into()),
                    Err(e) => return Err(e.into()),
                }
                info!("Email {} confirmed by code", email_id.0);
                Ok(command.recorded_effect(&*self.storage).await?)
            })
            .await
            .map_err(CommandError::refusal)?;
        email_to_proto(&email)
    }

    pub async fn list_emails(
        &self,
        caller: &Caller,
    ) -> Result<v1a::ListEmailsResponse, AccountError> {
        let emails = self.storage.list_profile_emails(caller.profile_id).await?;
        Ok(v1a::ListEmailsResponse {
            emails: emails
                .iter()
                .map(email_to_proto)
                .collect::<Result<_, _>>()?,
        })
    }
}

fn preferences_to_proto(preferences: &NotificationPreferences) -> v1a::NotificationPreferences {
    v1a::NotificationPreferences {
        categories: preferences
            .categories
            .iter()
            .map(|chosen| v1a::NotificationCategoryPreference {
                category: chosen.category.as_str().to_owned(),
                enabled: chosen.enabled || chosen.category.is_mandatory(),
                channels: chosen
                    .channels
                    .iter()
                    .map(|channel| channel.as_str().to_owned())
                    .collect(),
                mandatory: chosen.category.is_mandatory(),
            })
            .collect(),
    }
}

/// The choices a request makes, each category named once. A mandatory one
/// stays on and keeps a channel, whatever the request says of it.
fn chosen_categories(
    given: &[v1a::NotificationCategoryPreference],
) -> Result<Vec<CategoryPreference>, AccountError> {
    let refused = |reason: String| AccountError::InvalidField {
        field: "categories",
        reason,
    };
    let mut chosen: Vec<CategoryPreference> = Vec::with_capacity(given.len());
    for one in given {
        let category = NotificationCategory::parse(&one.category)
            .ok_or_else(|| refused(format!("no category {:?}", one.category)))?;
        if chosen.iter().any(|c| c.category == category) {
            return Err(refused(format!("{category} is named twice")));
        }
        let mut channels = Vec::with_capacity(one.channels.len());
        for name in &one.channels {
            // A webhook is an installation's, never an account's.
            let channel = NotificationChannel::parse(name)
                .filter(|channel| *channel != NotificationChannel::Webhook)
                .ok_or_else(|| refused(format!("no channel {name:?}")))?;
            if !channels.contains(&channel) {
                channels.push(channel);
            }
        }
        if category.is_mandatory() && channels.is_empty() {
            return Err(refused(format!("{category} needs a channel")));
        }
        chosen.push(CategoryPreference {
            enabled: one.enabled || category.is_mandatory(),
            category,
            channels,
        });
    }
    Ok(chosen)
}

fn consent_status(active: bool) -> i32 {
    if active {
        v1a::ConsentStatus::Active.into()
    } else {
        v1a::ConsentStatus::Inactive.into()
    }
}

// ── Claim value masking ──

/// A claim value masked for preview:
/// - email: first char + "***" + "@" + domain → "j***@example.com"
/// - phone: first 3 chars + "***" + last 4 → "+38***4567"
/// - name-like: first char + "***" → "A***"
/// - other: "***"
fn mask_claim_value(claim_name: &str, value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    match claim_name {
        "email" | "email_verified" => mask_email(value),
        "phone" | "phone_number" | "phone_number_verified" => mask_phone(value),
        "name" | "display_name" | "given_name" | "family_name" | "preferred_username"
        | "nickname" => mask_name(value),
        _ => "***".to_string(),
    }
}

/// "alice@example.com" → "a***@example.com"
fn mask_email(email: &str) -> String {
    if let Some((local, domain)) = email.split_once('@') {
        if local.is_empty() {
            return format!("***@{domain}");
        }
        let first = &local[..local.chars().next().map_or(0, |c| c.len_utf8())];
        format!("{first}***@{domain}")
    } else {
        // Not an email address: the generic mask.
        mask_name(email)
    }
}

/// "+380501234567" → "+38***4567"
fn mask_phone(phone: &str) -> String {
    let digits_only: String = phone
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '+')
        .collect();
    let len = digits_only.len();
    if len <= 4 {
        return "***".to_string();
    }
    let prefix_len = 3.min(len - 4);
    let prefix = &digits_only[..prefix_len];
    let suffix = &digits_only[len - 4..];
    format!("{prefix}***{suffix}")
}

/// "Alice" → "A***"
fn mask_name(name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    let first_char_len = name.chars().next().map_or(0, |c| c.len_utf8());
    format!("{}***", &name[..first_char_len])
}

// ── Messages ──

/// A request's phone label; an unspecified or unknown one is Mobile.
fn phone_label(v: i32) -> PhoneLabel {
    use v1::PhoneLabel as P;
    match P::try_from(v) {
        Ok(P::Home) => PhoneLabel::Home,
        Ok(P::Work) => PhoneLabel::Work,
        Ok(P::Fax) => PhoneLabel::Fax,
        Ok(P::Pager) => PhoneLabel::Pager,
        Ok(P::Main) => PhoneLabel::Main,
        Ok(P::Other) => PhoneLabel::Other,
        Ok(P::Custom) => PhoneLabel::Custom,
        _ => PhoneLabel::Mobile,
    }
}

/// A request's email label; an unspecified or unknown one is Personal.
fn email_label(v: i32) -> EmailLabel {
    use v1::EmailLabel as P;
    match P::try_from(v) {
        Ok(P::Work) => EmailLabel::Work,
        Ok(P::School) => EmailLabel::School,
        Ok(P::Other) => EmailLabel::Other,
        Ok(P::Custom) => EmailLabel::Custom,
        _ => EmailLabel::Personal,
    }
}

/// `p` as the API returns it; a stored id that is not a valid identifier of
/// its kind is corruption, never sent as it is.
fn phone_to_proto(p: &ProfilePhone) -> Result<v1::ProfilePhone, AccountError> {
    let label = match p.label {
        PhoneLabel::Mobile => v1::PhoneLabel::Mobile,
        PhoneLabel::Home => v1::PhoneLabel::Home,
        PhoneLabel::Work => v1::PhoneLabel::Work,
        PhoneLabel::Fax => v1::PhoneLabel::Fax,
        PhoneLabel::Pager => v1::PhoneLabel::Pager,
        PhoneLabel::Main => v1::PhoneLabel::Main,
        PhoneLabel::Other => v1::PhoneLabel::Other,
        PhoneLabel::Custom => v1::PhoneLabel::Custom,
    };
    Ok(v1::ProfilePhone {
        id: stored_id::<sid_ids::ProfilePhoneId, _>(p.id.0)
            .map_err(|e| internal("stored identifier", e))?,
        e164: p.e164,
        extension: p.extension,
        label: label.into(),
        custom_label: p.custom_label.clone(),
        is_primary: p.is_primary,
        can_receive_sms: p.can_receive_sms,
        can_receive_fax: p.can_receive_fax,
        can_receive_voice: p.can_receive_voice,
        verified: p.verified,
        verified_at: p.verified_at.map(to_timestamp),
    })
}

/// `e` as the API returns it; a corrupt stored id is never sent.
fn email_to_proto(e: &ProfileEmail) -> Result<v1::ProfileEmail, AccountError> {
    let label = match e.label {
        EmailLabel::Personal => v1::EmailLabel::Personal,
        EmailLabel::Work => v1::EmailLabel::Work,
        EmailLabel::School => v1::EmailLabel::School,
        EmailLabel::Other => v1::EmailLabel::Other,
        EmailLabel::Custom => v1::EmailLabel::Custom,
    };
    Ok(v1::ProfileEmail {
        id: stored_id::<sid_ids::ProfileEmailId, _>(e.id.0)
            .map_err(|e| internal("stored identifier", e))?,
        email: e.email.clone(),
        label: label.into(),
        custom_label: e.custom_label.clone(),
        is_primary: e.is_primary,
        verified: e.verified,
        verified_at: e.verified_at.map(to_timestamp),
    })
}

#[cfg(test)]
mod tests;
