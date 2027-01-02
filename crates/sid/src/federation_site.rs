// SPDX-License-Identifier: AGPL-3.0-only
//! This installation as a site of the federation: its key, its enrollment
//! by the platform, and what it states about whom it admits.
//!
//! In plain words: to receive employees of other organizations, an
//! installation first makes itself known to the platform. It creates one
//! key of its own and hands the public half, with the addresses it is
//! entered at, to its organization's manager, who has the platform certify
//! them. The installation keeps the certificate it gets back. From then on
//! it can state, signed with that key, whom it admits at each of its
//! entries, and another organization's installation can check that
//! statement before sending anyone here.
//!
//! Nothing here calls the platform: the request and the certificate travel
//! through the administrator. The installation never certifies anything and
//! decides nothing for anyone else: a signed statement repeats its own
//! stored login settings.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::site_setup::RecordedAdmissions;
use sid_authn::caller::{Caller, CallerError};
use sid_authn::instance_secret::{self, InstanceSecretError};
use sid_authn::work_runner::{RetrySchedule, WorkHandler, WorkOutcome};
use sid_core::Error as SidError;
use sid_core::models::{
    AdmissionPublication, AuditEntry, ComparisonReason, InstanceSecret, InviteReceiver,
    IssuerAuthority, LoginSettings, MutationContext, OrgId, PendingComparison, PlatformAdmissions,
    ProfileId, SiteEnrollment,
};
use sid_core::models::{ClaimedWork, NewWork, SITE_ADMISSION_PUBLICATION_KIND, WorkKind};
use sid_fed::admission::{Admission, sealed};
use sid_fed::held_disclosure::{ConditionContext, HeldAnswer};
use sid_fed::participant::{Mount, Participant, key_record};
use sid_fed::passport_path::AcceptedParticipant;
use sid_fed::recipient::{PresentedIdentities, RecipientError};
use sid_fed::site_key::{SiteKey, SiteKeyError};
use sid_keys::KeyManager;
use sid_plugin::federated_sites::AnsweredSite;
use sid_plugin::registration_invitation::{InvitationError, InvitationTransport, IssuedInvitation};
use sid_plugin::site_admission::{AdmissionPublisher, PublishError, Published};
use sid_plugin::storage::StorageBackend;

/// How long a site's request for a registration invitation is good for: it is
/// handed to the platform at once, not kept.
const INVITATION_VALIDITY: Duration = Duration::from_secs(5 * 60);

/// How long a site's invitation notice stands: it is handed over at once, and
/// each attempt signs a new one.
const NOTICE_VALIDITY: Duration = Duration::from_secs(5 * 60);

/// `name` as a notice may carry it: one line, no longer than a notice takes;
/// none when nothing is left of it.
fn shown_name(name: &str) -> Option<String> {
    let line: String = name.chars().filter(|c| !c.is_control()).collect();
    let line = line.trim();
    let end = line.floor_char_boundary(sid_fed::invitation_notice::MAX_SHOWN_NAME);
    let shown = line[..end].trim_end();
    (!shown.is_empty()).then(|| shown.to_owned())
}

/// How long a site's freshness question stands: it is answered at once. Well
/// within what a source accepts, so clocks that differ a little agree on it.
const FRESHNESS_VALIDITY: Duration = Duration::from_secs(2 * 60);

/// How many times a certificate is held again when another one lands
/// between its read and its write.
const WRITE_ATTEMPTS: usize = 4;

/// What became of a platform record kept for comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordKept {
    /// The waiting settings carry the given record (or none, when dropped).
    Kept,
    /// No settings wait for comparison: there is nothing to keep it with.
    NothingWaits,
    /// Another certificate than the one the record was checked against is
    /// held now: the record is not this certificate's to keep.
    AnotherEnrollment,
}

/// Keep `platform` (or drop the record, with none) as what the waiting
/// settings are compared with, whatever they wait for, only while
/// `enrollment` is the certificate held: a record is always the held
/// site's. A certificate held while the record is written drops it again:
/// either its own drop reads the record written here, or the enrollment
/// read after the write here sees that certificate and drops the record.
pub(crate) async fn keep_platform_record(
    storage: &dyn StorageBackend,
    enrollment: &SiteEnrollment,
    platform: Option<PlatformAdmissions>,
    audit_entry: impl Fn() -> AuditEntry,
) -> Result<RecordKept, SidError> {
    let mut expected = Some(enrollment.clone());
    let mut platform = platform;
    let mut outcome = RecordKept::Kept;
    for _ in 0..WRITE_ATTEMPTS {
        let Some(held) = storage.login_settings().await? else {
            return Ok(RecordKept::NothingWaits);
        };
        let Some(pending) = &held.pending_comparison else {
            return Ok(RecordKept::NothingWaits);
        };
        let current = storage.site_enrollment().await?;
        if current != expected {
            if platform.is_none() {
                return Ok(outcome);
            }
            return Ok(RecordKept::AnotherEnrollment);
        }
        if pending.platform != platform {
            let kept = LoginSettings {
                pending_comparison: Some(PendingComparison {
                    reason: pending.reason,
                    platform: platform.clone(),
                }),
                ..held.clone()
            };
            if !storage
                .set_login_settings(&kept, Some(&held), audit_entry().into())
                .await?
            {
                continue;
            }
        }
        if platform.is_none() {
            return Ok(outcome);
        }
        // Written: if another certificate was held meanwhile, drop the
        // record from the settings that wait under it.
        let after = storage.site_enrollment().await?;
        if after == expected {
            return Ok(RecordKept::Kept);
        }
        expected = after;
        platform = None;
        outcome = RecordKept::AnotherEnrollment;
    }
    Err(SidError::Storage(
        "the login settings kept changing while the platform's record was kept".into(),
    ))
}

/// Why a site operation was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum FederationSiteError {
    /// The caller is not admitted.
    #[error(transparent)]
    Caller(#[from] CallerError),
    /// The store failed.
    #[error("store: {0}")]
    Store(#[from] SidError),
    /// The site's key could not be made, opened or used.
    #[error("site key: {0}")]
    Key(String),
    /// The certificate is not an enrolled site's on a path this installation
    /// admits, or its status forbids relying on it.
    #[error(transparent)]
    Refused(RecipientError),
    /// The certificate certifies another key than this site's.
    #[error("the certificate is for another key than this site's")]
    AnotherKey,
    /// The certificate enrolls a site of another organization.
    #[error("the certificate is for another organization than this installation's")]
    AnotherOrganization,
    /// The certificate lists an entry this installation does not serve, or
    /// a statement was asked for one its certificate does not list.
    #[error("{0} is not an entry of this site")]
    NotAnEntry(String),
    /// No certified entry of this installation serves the domain.
    #[error("{0} is not served here")]
    NotServed(String),
    /// The domain is this installation's, and no one certified entry can be
    /// named for it: its address lapsed, or several could be meant.
    #[error("no one certified entry can be named for {0}")]
    EntryUndetermined(String),
    /// The installation holds no enrollment yet.
    #[error("this installation is not enrolled as a site")]
    NotEnrolled,
    /// Other certificates kept landing between this one's read and write.
    #[error("the site enrollment kept changing")]
    Contended,
    /// This build names no platform to invite to.
    #[error("this installation names no platform to invite to")]
    NoPlatform,
    /// The platform issued no usable invitation or did not answer.
    #[error(transparent)]
    Invitation(#[from] InvitationError),
    /// The login settings wait for the administrator's comparison with what
    /// the platform last accepted: the site states nothing of them meanwhile.
    #[error("the login settings wait for comparison with the platform's record")]
    AwaitingComparison,
    /// The platform's record brought with the certificate is not this
    /// site's.
    #[error(transparent)]
    Record(#[from] crate::site_setup::RecordError),
    /// A record was brought while no settings wait for comparison: it would
    /// go unused.
    #[error("no login settings wait for comparison with the platform's record")]
    NothingToCompare,
}

impl FederationSiteError {
    /// Whether the evidence to decide on is missing now, rather than the
    /// request refused: the same request may be retried.
    pub fn undecided(&self) -> bool {
        match self {
            Self::Refused(refused) => refused.undecided(),
            Self::Invitation(InvitationError::Unavailable(_)) => true,
            Self::Store(_) | Self::Contended => true,
            _ => false,
        }
    }
}

impl From<SiteKeyError> for FederationSiteError {
    fn from(e: SiteKeyError) -> Self {
        Self::Key(e.to_string())
    }
}

impl From<InstanceSecretError<SiteKeyError>> for FederationSiteError {
    fn from(e: InstanceSecretError<SiteKeyError>) -> Self {
        match e {
            InstanceSecretError::Storage(e) => Self::Store(e),
            other => Self::Key(other.to_string()),
        }
    }
}

/// What the organization's manager takes to the platform to have this site
/// enrolled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentRequest {
    /// The site's public key (DER `SubjectPublicKeyInfo`).
    pub public_key: Vec<u8>,
    /// The TXT value publishing that key under the organization's verified
    /// domain, at the `_sid-fed` name.
    pub key_record: String,
    /// The addresses this installation is entered at.
    pub mounts: Vec<Mount>,
}

/// An entry of this site with the certificate that lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertifiedEntry {
    pub mount: Mount,
    /// The site's certificate (DER).
    pub certificate: Vec<u8>,
    /// The certificates above it (DER), its issuer first.
    pub chain: Vec<Vec<u8>>,
}

/// The invitations other installations' sites sent to the accounts here, with
/// the site that states which of them it delivered to whom.
pub struct DeliveredInvitations {
    noticed: Arc<dyn crate::account::NoticedInvitations>,
    site: FederationSite,
}

impl DeliveredInvitations {
    pub fn new(noticed: Arc<dyn crate::account::NoticedInvitations>, site: FederationSite) -> Self {
        Self { noticed, site }
    }

    /// The invitation `organization`'s `site` `requested`, when it was
    /// delivered to `holder`.
    pub async fn invitation(
        &self,
        (organization, site): (uuid::Uuid, uuid::Uuid),
        requested: &sid_core::models::RequestedInvitation,
        holder: ProfileId,
    ) -> Result<Option<crate::account::DeliveredInvitation>, SidError> {
        let from = crate::account::InvitingSite {
            organization,
            site,
            invitation: requested.invitation,
        };
        self.noticed.delivered_to(&from, holder).await
    }

    /// The site's confirmation, for the signed request of the site `from`
    /// (its organization and itself), that the invitation it `requested` was
    /// delivered to `holder`, who presents `binding` there; none when it was
    /// not. Whether the holder lets that site know is the caller's to
    /// establish.
    pub async fn confirmation(
        &self,
        from: (uuid::Uuid, uuid::Uuid),
        requested: &sid_core::models::RequestedInvitation,
        holder: ProfileId,
        binding: uuid::Uuid,
    ) -> Result<Option<sid_core::models::InvitationConfirmation>, FederationSiteError> {
        if self.invitation(from, requested, holder).await?.is_none() {
            return Ok(None);
        }
        let signed = self
            .site
            .invitation_confirmation(requested, binding)
            .await?;
        Ok(Some(sid_core::models::InvitationConfirmation::Site(signed)))
    }
}

/// The domains the platform hosting an installation assigned to it.
#[async_trait::async_trait]
pub trait AssignedDomains: Send + Sync {
    /// Whether `domain`, a whole lowercase domain, is assigned to the
    /// installation now. An assignment that cannot be read is an error, never
    /// an absent one.
    async fn serves(&self, domain: &str) -> Result<bool, SidError>;
}

/// The shared host an installation is served on among others.
#[derive(Clone)]
pub struct SharedHost {
    /// Its exact origin: the installation's issuers are entered at their
    /// addressed mounts there.
    pub origin: url::Origin,
    /// The domains assigned to this installation of it.
    pub domains: Arc<dyn AssignedDomains>,
}

/// The site of one installation.
pub struct FederationSite {
    storage: Arc<dyn StorageBackend>,
    keys: Arc<dyn KeyManager>,
    identities: Arc<dyn PresentedIdentities>,
    /// The organization this installation serves.
    organization: OrgId,
    /// The shared host this installation is served on, when it is.
    shared: Option<SharedHost>,
}

/// Which of the certified `mounts` serves `domain`: exactly the one it is
/// `bound` to, or, unbound, the only one there is, at exactly that host.
/// Any other unbound domain is not served; a lapsed binding, or a host that
/// is one of several entries', names none.
fn entry_for(
    domain: &str,
    bound: Option<&str>,
    mounts: &[Mount],
) -> Result<Mount, FederationSiteError> {
    let undetermined = || FederationSiteError::EntryUndetermined(domain.to_owned());
    match (bound, mounts) {
        (Some(bound), _) => mounts
            .iter()
            .find(|m| m.as_str() == bound)
            .cloned()
            .ok_or_else(undetermined),
        (None, mounts) if !mounts.iter().any(|m| m.host() == domain) => {
            Err(FederationSiteError::NotServed(domain.to_owned()))
        }
        (None, [only]) => Ok(only.clone()),
        (None, _) => Err(undetermined()),
    }
}

/// Who states something at `now` under the certificate `held`, `accepted`
/// then, as the site entered at `mount`: no longer than the certificate and
/// its path stand.
fn stated_by(
    held: SiteEnrollment,
    accepted: &AcceptedParticipant,
    mount: &Mount,
    now: SystemTime,
) -> Result<sid_fed::site_statement::StatedBy, FederationSiteError> {
    let not_after = (now + NOTICE_VALIDITY)
        .min(accepted.until)
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .ok_or_else(|| FederationSiteError::Key("a time outside the epoch".into()))?;
    Ok(sid_fed::site_statement::StatedBy {
        organization: accepted.participant.organization.into_uuid(),
        site: accepted.participant.site.into_uuid(),
        mount: mount.clone(),
        not_after,
        certificate: held.certificate,
        chain: held.chain,
    })
}

impl FederationSite {
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        keys: Arc<dyn KeyManager>,
        identities: Arc<dyn PresentedIdentities>,
        organization: OrgId,
    ) -> Self {
        Self {
            storage,
            keys,
            identities,
            organization,
            shared: None,
        }
    }

    /// The site of an installation served on the shared host `host`, as the
    /// hosting runtime reads it from the platform's approved references.
    #[must_use]
    pub fn served_on(mut self, host: SharedHost) -> Self {
        self.shared = Some(host);
        self
    }

    /// The site's key, made and sealed on first use: every replica opens
    /// the one stored first.
    async fn key(&self) -> Result<SiteKey, FederationSiteError> {
        let sealed = instance_secret::load_or_create(
            self.storage.as_ref(),
            self.keys.as_ref(),
            InstanceSecret::FederationSiteKey,
            SiteKey::generate,
        )
        .await?;
        Ok(SiteKey::read(&sealed)?)
    }

    /// The addresses this installation is entered at: the admitted mounts
    /// of the issuers it serves for its own organization, on the shared host
    /// when it is served there, else their exact URLs.
    async fn served(&self) -> Result<Vec<Mount>, SidError> {
        let mut mounts = Vec::new();
        for issuer in self.storage.list_oidc_issuers().await? {
            if issuer.authority != IssuerAuthority::Local
                || issuer.recipient_org != self.organization
            {
                continue;
            }
            // An issuer URL that is not a mount (it would not be `https`)
            // is no entry another installation can be sent to.
            if let Some(mount) = Mount::parse(&sid_authn::issuer::entry_mount(
                &issuer,
                self.shared.as_ref().map(|host| &host.origin),
            )) {
                mounts.push(mount);
            }
        }
        Ok(mounts)
    }

    /// The addresses this installation may bind domains to: those it is
    /// entered at. None on a shared host, whose platform assigns the domains.
    pub(crate) async fn own_entries(&self) -> Result<Option<Vec<Mount>>, SidError> {
        match self.shared {
            Some(_) => Ok(None),
            None => self.served().await.map(Some),
        }
    }

    /// The certified entry that serves `domain` now. A domain bound to an
    /// address is served there or not at all: once the certificate or the
    /// installation no longer has that address, no other takes its place.
    /// Any other domain is served only by an installation with one entry, at
    /// exactly that host. On a shared host the platform's assignment alone
    /// answers, whatever the installation stores, and the one certified entry
    /// serves it: the host's own name belongs to no single installation.
    pub async fn entry_serving(&self, domain: &str) -> Result<CertifiedEntry, FederationSiteError> {
        let not_served = || FederationSiteError::NotServed(domain.to_owned());
        if let Some(host) = &self.shared
            && !host.domains.serves(domain).await?
        {
            return Err(not_served());
        }
        let held = self
            .storage
            .site_enrollment()
            .await?
            .ok_or_else(not_served)?;
        let accepted = self
            .accept(&held.certificate, &held.chain, SystemTime::now())
            .await?;
        let mounts = &accepted.participant.mounts;
        let mount = if self.shared.is_some() {
            match mounts.as_slice() {
                [only] => only.clone(),
                _ => return Err(FederationSiteError::EntryUndetermined(domain.to_owned())),
            }
        } else {
            let bound = self
                .storage
                .web_settings()
                .await?
                .into_iter()
                .flat_map(|settings| settings.served_domains)
                .find(|served| served.domain == domain);
            entry_for(domain, bound.as_ref().map(|b| b.mount.as_str()), mounts)?
        };
        Ok(CertifiedEntry {
            mount,
            certificate: held.certificate,
            chain: held.chain,
        })
    }

    /// What to take to the platform to enroll this site, for an
    /// administrator. Asking again answers the same key.
    pub async fn enrollment_request(
        &self,
        caller: &Caller,
    ) -> Result<EnrollmentRequest, FederationSiteError> {
        caller.require_admin()?;
        self.provisioned_request().await
    }

    /// What the host that provisions this installation takes to the
    /// platform to enroll its site: the same key and mounts an
    /// administrator's request answers.
    pub async fn provisioned_request(&self) -> Result<EnrollmentRequest, FederationSiteError> {
        let public_key = self.key().await?.public_key()?;
        Ok(EnrollmentRequest {
            key_record: key_record(&public_key),
            public_key,
            mounts: self.served().await?,
        })
    }

    /// `certificate` and the `chain` above it, accepted as this site's
    /// enrollment now: an enrolled site's certificate under the
    /// installation's status policy, for this site's key, this
    /// installation's organization and only entries it serves.
    async fn accept(
        &self,
        certificate: &[u8],
        chain: &[Vec<u8>],
        at: SystemTime,
    ) -> Result<AcceptedParticipant, FederationSiteError> {
        let policy = crate::login_settings::in_force(self.storage.as_ref())
            .await?
            .status_policy;
        let accepted = self
            .identities
            .accept_participant(certificate, chain, &policy, at)
            .await
            .map_err(FederationSiteError::Refused)?;
        if accepted.public_key != self.key().await?.public_key()? {
            return Err(FederationSiteError::AnotherKey);
        }
        if accepted.participant.organization != self.organization {
            return Err(FederationSiteError::AnotherOrganization);
        }
        let served = self.served().await?;
        if let Some(elsewhere) = accepted
            .participant
            .mounts
            .iter()
            .find(|mount| !served.contains(mount))
        {
            return Err(FederationSiteError::NotAnEntry(elsewhere.to_string()));
        }
        Ok(accepted)
    }

    /// Hold the certificate the platform issued for this site, with the
    /// `chain` above it, for an administrator; a renewal replaces the one
    /// held. Holding the certificate already held changes nothing.
    pub async fn hold(
        &self,
        caller: &Caller,
        certificate: Vec<u8>,
        chain: Vec<Vec<u8>>,
    ) -> Result<Participant, FederationSiteError> {
        caller.require_admin()?;
        self.hold_as(
            || {
                AuditEntry::admin(
                    caller.profile_id.to_string(),
                    "federation_site.hold_enrollment",
                    "site_enrollment",
                )
            },
            certificate,
            chain,
        )
        .await
    }

    /// [`hold`](Self::hold), and keep the platform's record `recorded` of
    /// this site with the settings that wait for comparison, after it is
    /// checked as this site's record of the entries the certificate lists.
    pub async fn hold_with_platform_record(
        &self,
        caller: &Caller,
        certificate: Vec<u8>,
        chain: Vec<Vec<u8>>,
        recorded: RecordedAdmissions,
    ) -> Result<Participant, FederationSiteError> {
        caller.require_admin()?;
        let audit_entry = |action: &str, resource: &str| {
            AuditEntry::admin(caller.profile_id.to_string(), action, resource)
        };
        // Checked before anything is written: a record that would go unused
        // or is not this site's leaves the certificate as it was.
        let waiting = self.storage.login_settings().await?;
        if waiting
            .as_ref()
            .is_none_or(|settings| settings.pending_comparison.is_none())
        {
            return Err(FederationSiteError::NothingToCompare);
        }
        let accepted = self.accept(&certificate, &chain, SystemTime::now()).await?;
        let platform = crate::site_setup::platform_record(
            self.identities.as_ref(),
            crate::site_setup::CertifiedSite {
                organization: self.organization,
                site: accepted.participant.site,
            },
            &certificate,
            &accepted.participant.mounts,
            &recorded,
        )
        .await?;
        let enrollment = SiteEnrollment {
            certificate: certificate.clone(),
            chain: chain.clone(),
        };
        let participant = self
            .hold_as(
                || audit_entry("federation_site.hold_enrollment", "site_enrollment"),
                certificate,
                chain,
            )
            .await?;
        match keep_platform_record(self.storage.as_ref(), &enrollment, Some(platform), || {
            audit_entry("federation_site.keep_platform_record", "login_settings")
        })
        .await?
        {
            RecordKept::Kept => Ok(participant),
            RecordKept::NothingWaits => Err(FederationSiteError::NothingToCompare),
            RecordKept::AnotherEnrollment => Err(FederationSiteError::Contended),
        }
    }

    /// Hold the certificate the platform issued for this site, for the host
    /// that provisions it (`actor`, its audit name), with the same checks and
    /// publication as an administrator's [`hold`](Self::hold).
    pub async fn hold_provisioned(
        &self,
        actor: &str,
        certificate: Vec<u8>,
        chain: Vec<Vec<u8>>,
    ) -> Result<Participant, FederationSiteError> {
        self.hold_as(|| provisioned_audit(actor), certificate, chain)
            .await
    }

    async fn hold_as(
        &self,
        audit_entry: impl Fn() -> AuditEntry,
        certificate: Vec<u8>,
        chain: Vec<Vec<u8>>,
    ) -> Result<Participant, FederationSiteError> {
        let accepted = self.accept(&certificate, &chain, SystemTime::now()).await?;
        let enrollment = SiteEnrollment { certificate, chain };
        for _ in 0..WRITE_ATTEMPTS {
            let held = self.storage.site_enrollment().await?;
            if held.as_ref() == Some(&enrollment) {
                return Ok(accepted.participant);
            }
            let mut audit = MutationContext::from(audit_entry());
            // The platform holds statements signed under the certificate it
            // knows; a first or renewed one owes it the current statements.
            audit
                .work
                .push(AdmissionPublication::Enrollment(&enrollment).work());
            if self
                .storage
                .set_site_enrollment(&enrollment, held.as_ref(), audit)
                .await?
            {
                // A record kept for comparison was checked against the
                // certificate replaced here: it is dropped, not carried over
                // to another site. Settings that wait for nothing, or a hold
                // that replaced this one meanwhile, leave nothing to drop.
                keep_platform_record(self.storage.as_ref(), &enrollment, None, &audit_entry)
                    .await?;
                return Ok(accepted.participant);
            }
        }
        Err(FederationSiteError::Contended)
    }

    /// The site this installation is enrolled as, for an administrator;
    /// none before a certificate was held. The held certificate is accepted
    /// again now: one the platform withdrew since is an error, not a site.
    pub async fn enrolled(
        &self,
        caller: &Caller,
    ) -> Result<Option<Participant>, FederationSiteError> {
        caller.require_admin()?;
        let Some(held) = self.storage.site_enrollment().await? else {
            return Ok(None);
        };
        Ok(Some(
            self.accept(&held.certificate, &held.chain, SystemTime::now())
                .await?
                .participant,
        ))
    }

    /// The site's signed statement of whom this installation admits at its
    /// entry `mount`, for an administrator: the stored login settings as
    /// they are now, good while the site's certificate is. The statement
    /// decides nothing here: every arrival is decided again from the
    /// settings in force then.
    pub async fn admission(
        &self,
        caller: &Caller,
        mount: &Mount,
    ) -> Result<Vec<u8>, FederationSiteError> {
        caller.require_admin()?;
        let now = SystemTime::now();
        let held = self
            .storage
            .site_enrollment()
            .await?
            .ok_or(FederationSiteError::NotEnrolled)?;
        let accepted = self.accept(&held.certificate, &held.chain, now).await?;
        if !accepted.participant.admits(mount) {
            return Err(FederationSiteError::NotAnEntry(mount.to_string()));
        }
        self.signed(held, &accepted, mount, now).await
    }

    /// The site's signed request, under its reference `request`, for an
    /// invitation of one visitor who came through its entry `mount` to
    /// register an account with the platform; good for a few minutes and no
    /// longer than the site's certificate stands. Who may ask for it is
    /// decided where the call enters: the application's own server, never a
    /// browser.
    pub async fn invitation(
        &self,
        mount: &Mount,
        request: uuid::Uuid,
    ) -> Result<Vec<u8>, FederationSiteError> {
        use sid_fed::registration_invitation::{Invitation, sealed};
        let now = SystemTime::now();
        let held = self
            .storage
            .site_enrollment()
            .await?
            .ok_or(FederationSiteError::NotEnrolled)?;
        let accepted = self.accept(&held.certificate, &held.chain, now).await?;
        if !accepted.participant.admits(mount) {
            return Err(FederationSiteError::NotAnEntry(mount.to_string()));
        }
        let second = |at: SystemTime| {
            at.duration_since(SystemTime::UNIX_EPOCH)
                .ok()
                .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
                .ok_or_else(|| FederationSiteError::Key("a time outside the epoch".into()))
        };
        let invitation = Invitation {
            organization: accepted.participant.organization.into_uuid(),
            site: accepted.participant.site.into_uuid(),
            mount: mount.clone(),
            request,
            not_before: second(now)?,
            not_after: second((now + INVITATION_VALIDITY).min(accepted.until))?,
            certificate: held.certificate,
            chain: held.chain,
        };
        let key = self.key().await?;
        sealed(&invitation.payload(), |input| {
            Ok::<_, FederationSiteError>(key.sign(input))
        })
    }

    /// Invite one visitor who came through `mount` to register with the
    /// platform through `platform`, under the reference `request`: the
    /// invitation the platform issued. It issues one invitation per site and
    /// reference, so the same reference answers the same invitation while it
    /// can be used.
    pub async fn invite(
        &self,
        platform: &dyn InvitationTransport,
        mount: &Mount,
        request: uuid::Uuid,
    ) -> Result<IssuedInvitation, FederationSiteError> {
        let signed = self.invitation(mount, request).await?;
        Ok(platform.issue(&signed).await?)
    }

    /// The site's signed notice of `invite` for whom `to` names, to be taken
    /// by the site entered at `receiver` alone, or by the platform when there
    /// is none; `application` is the one the
    /// invite leads to. They are shown the site's name, or its host
    /// while it has none. The holder returns through the site's first
    /// certified entry, whichever issuer the application belongs to.
    pub async fn invitation_notice(
        &self,
        invite: &sid_core::models::Invite,
        receiver: Option<&Mount>,
        to: sid_fed::invitation_notice::Invited,
        application: Option<&str>,
    ) -> Result<Vec<u8>, FederationSiteError> {
        use sid_fed::invitation_notice::{NOTICE, Notice};
        use sid_fed::site_statement::sealed;
        let now = SystemTime::now();
        let held = self
            .storage
            .site_enrollment()
            .await?
            .ok_or(FederationSiteError::NotEnrolled)?;
        let accepted = self.accept(&held.certificate, &held.chain, now).await?;
        let mount = accepted
            .participant
            .mounts
            .first()
            .ok_or(FederationSiteError::NotEnrolled)?;
        let name = self
            .storage
            .web_settings()
            .await?
            .and_then(|settings| settings.site_name);
        let host = url::Url::parse(mount.as_str())
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_else(|| mount.to_string());
        let notice = Notice {
            by: stated_by(held, &accepted, mount, now)?,
            invitation: invite.id.into_uuid(),
            receiver: receiver.cloned(),
            to,
            inviter: name.as_deref().and_then(shown_name).unwrap_or(host),
            application: application.and_then(shown_name),
            display: invite.display.clone(),
            ends_at: invite.expires_at.map(jiff::Timestamp::as_second),
        };
        let key = self.key().await?;
        sealed(NOTICE, &notice.payload(), |input| {
            Ok::<_, FederationSiteError>(key.sign(input))
        })
    }

    /// The site's signed receipt that it took the signed notice `sent` at its
    /// entry `mount`. It is the same whomever the notice names, known here or
    /// not.
    pub async fn invitation_receipt(
        &self,
        sent: &[u8],
        mount: &Mount,
    ) -> Result<Vec<u8>, FederationSiteError> {
        use sid_fed::invitation_notice::{RECEIPT, Receipt, statement_digest};
        use sid_fed::site_statement::sealed;
        let now = SystemTime::now();
        let held = self
            .storage
            .site_enrollment()
            .await?
            .ok_or(FederationSiteError::NotEnrolled)?;
        let accepted = self.accept(&held.certificate, &held.chain, now).await?;
        if !accepted.participant.admits(mount) {
            return Err(FederationSiteError::NotAnEntry(mount.to_string()));
        }
        let receipt = Receipt {
            by: stated_by(held, &accepted, mount, now)?,
            notice: statement_digest(sent),
        };
        let key = self.key().await?;
        sealed(RECEIPT, &receipt.payload(), |input| {
            Ok::<_, FederationSiteError>(key.sign(input))
        })
    }

    /// The site's signed statement that it delivered the invitation
    /// `requested` names to the holder of `binding`, for exactly the signed
    /// request that named it. Whether it was delivered is the caller's to
    /// establish ([`DeliveredInvitations`]).
    async fn invitation_confirmation(
        &self,
        requested: &sid_core::models::RequestedInvitation,
        binding: uuid::Uuid,
    ) -> Result<Vec<u8>, FederationSiteError> {
        use sid_fed::invitation_notice::{CONFIRMATION, Confirmation};
        use sid_fed::site_statement::sealed;
        let now = SystemTime::now();
        let held = self
            .storage
            .site_enrollment()
            .await?
            .ok_or(FederationSiteError::NotEnrolled)?;
        let accepted = self.accept(&held.certificate, &held.chain, now).await?;
        let mount = accepted
            .participant
            .mounts
            .first()
            .ok_or(FederationSiteError::NotEnrolled)?;
        let confirmation = Confirmation {
            by: stated_by(held, &accepted, mount, now)?,
            invitation: requested.invitation,
            binding,
            request: requested.request,
        };
        let key = self.key().await?;
        sealed(CONFIRMATION, &confirmation.payload(), |input| {
            Ok::<_, FederationSiteError>(key.sign(input))
        })
    }

    /// The site another installation `answered` with, verified now: its
    /// participant certificate under this installation's status policy, and
    /// the entry as one that certificate lists. An answer naming any other
    /// address is nobody's.
    pub async fn verified_site(
        &self,
        answered: &AnsweredSite,
    ) -> Result<(InviteReceiver, Mount), FederationSiteError> {
        let policy = crate::login_settings::in_force(self.storage.as_ref())
            .await?
            .status_policy;
        let accepted = self
            .identities
            .accept_participant(
                &answered.certificate,
                &answered.chain,
                &policy,
                SystemTime::now(),
            )
            .await
            .map_err(FederationSiteError::Refused)?;
        let mount = Mount::parse(&answered.mount)
            .filter(|mount| accepted.participant.admits(mount))
            .ok_or_else(|| FederationSiteError::NotAnEntry(answered.mount.clone()))?;
        let site = InviteReceiver::Site {
            organization: accepted.participant.organization.into_uuid(),
            site: accepted.participant.site.into_uuid(),
        };
        Ok((site, mount))
    }

    /// The site that took the notice `sent` to its entry `mount`, by its
    /// signed `receipt`.
    pub async fn receipt_signer(
        &self,
        receipt: &[u8],
        sent: &[u8],
        mount: &Mount,
    ) -> Result<InviteReceiver, FederationSiteError> {
        let policy = crate::login_settings::in_force(self.storage.as_ref())
            .await?
            .status_policy;
        let took = self
            .identities
            .accept_invitation_receipt(receipt, (sent, mount), &policy, SystemTime::now())
            .await
            .map_err(FederationSiteError::Refused)?;
        Ok(InviteReceiver::Site {
            organization: took.organization,
            site: took.site,
        })
    }

    /// Whether a site certificate is held: only an enrolled site signs what
    /// an entry requires of the identity it brings back.
    pub async fn is_enrolled(&self) -> Result<bool, FederationSiteError> {
        Ok(self.storage.site_enrollment().await?.is_some())
    }

    /// The site's signed disclosure request for exactly `entry`: its claim
    /// requests as retained with the entry, in name order, bound to the
    /// entry's parameters and end, under the held certificate accepted now.
    /// When the entry offers the answer this installation holds for its
    /// known Binding, the request carries that answer's condition, and the
    /// offered request is returned to be kept with the entry; an answer
    /// that cannot be read offers nothing and the delivery is ordinary.
    pub async fn sign_disclosure_request(
        &self,
        entry: &sid_authn::federated_entry::SignedEntry<'_, HeldAnswer>,
    ) -> Result<sid_authn::federated_entry::SignedRequest, FederationSiteError> {
        use sid_fed::disclosure_request as request;
        let now = SystemTime::now();
        let held = self
            .storage
            .site_enrollment()
            .await?
            .ok_or(FederationSiteError::NotEnrolled)?;
        let accepted = self.accept(&held.certificate, &held.chain, now).await?;
        // Each claim with the site's own client requirement signed in it:
        // never inferred from a scope or a grant.
        let mut claims: Vec<request::RequestedClaim> = entry
            .claims
            .iter()
            .map(request::RequestedClaim::from)
            .collect();
        claims.sort_by(|a, b| a.name.cmp(&b.name));
        let mut statement = request::DisclosureRequest {
            organization: accepted.participant.organization.into_uuid(),
            site: accepted.participant.site.into_uuid(),
            issuer: entry.issuer.to_owned(),
            client_id: entry.client_id.to_owned(),
            redirect_uri: entry.redirect_uri.to_owned(),
            nonce: entry.nonce.to_owned(),
            state: entry.state.to_owned(),
            code_challenge: entry.code_challenge.to_owned(),
            not_after: entry.not_after.as_second(),
            claims,
            held_disclosure: None,
            invitation: entry.invitation.map(sid_core::models::InviteId::into_uuid),
        };
        // Identity alone names no answer to hold, and an answer without the
        // material a required claim asks for is not offered: its reference
        // could only be refused, so the delivery is ordinary.
        // One projection of the held answer on this request decides both.
        if !statement.claims.is_empty()
            && let Some(prepared) = entry
                .held_answer
                .and_then(|held| held.prepare(&statement))
                .filter(|prepared| prepared.can_answer(&statement))
        {
            statement.held_disclosure = prepared.condition(&ConditionContext {
                request: &statement,
                recipient: accepted.participant.organization.into_uuid(),
            });
        }
        let payload = statement.payload();
        let key = self.key().await?;
        let signed = request::sealed(&payload, |input| {
            Ok::<_, FederationSiteError>(key.sign(input))
        })?;
        Ok(sid_authn::federated_entry::SignedRequest {
            statement: signed,
            digest: statement.digest(),
            condition: statement.held_disclosure.map(|_| payload),
        })
    }

    /// The site's signed question whether `held`, the answer it verified for
    /// the Binding known at `issuer` to its client `client_id`, still stands
    /// for `claims`, with what its answer is applied by. None when the
    /// evidence of the copy cannot be read: there is nothing to ask about.
    pub async fn sign_freshness_request(
        &self,
        (issuer, client_id): (&str, &str),
        held: &HeldAnswer,
        claims: &[sid_core::models::consent::ClaimRequest],
        now: SystemTime,
    ) -> Result<Option<(Vec<u8>, sid_fed::claim_freshness::PendingCheck)>, FederationSiteError>
    {
        use base64::Engine as _;
        use sid_fed::claim_freshness::{
            FreshnessRequest, PendingCheck, request_digest, sealed_request,
        };
        let enrollment = self
            .storage
            .site_enrollment()
            .await?
            .ok_or(FederationSiteError::NotEnrolled)?;
        let accepted = self
            .accept(&enrollment.certificate, &enrollment.chain, now)
            .await?;
        let recipient = accepted.participant.organization.into_uuid();
        let mut claims: Vec<sid_fed::disclosure_request::RequestedClaim> =
            claims.iter().map(Into::into).collect();
        claims.sort_by(|a, b| a.name.cmp(&b.name));
        let not_after = (now + FRESHNESS_VALIDITY)
            .min(accepted.until)
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
            .ok_or_else(|| FederationSiteError::Key("a time outside the epoch".into()))?;
        let Some(request) = (FreshnessRequest {
            organization: recipient,
            site: accepted.participant.site.into_uuid(),
            issuer: issuer.to_owned(),
            client_id: client_id.to_owned(),
            binding: held.binding,
            source: held.source,
            nonce: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(rand::random::<[u8; 32]>()),
            not_after,
            claims,
            held_disclosure: [0; 32],
            certificate: enrollment.certificate,
            chain: enrollment.chain,
        })
        .about(held, recipient) else {
            return Ok(None);
        };
        let key = self.key().await?;
        let signed = sealed_request(&request.payload(), |input| {
            Ok::<_, FederationSiteError>(key.sign(input))
        })?;
        let digest = request_digest(&signed);
        Ok(Some((
            signed,
            PendingCheck {
                request,
                digest,
                recipient,
            },
        )))
    }

    /// The statements of every entry the held certificate lists, signed now
    /// from the stored settings, with those settings: what the platform is
    /// owed. None before a certificate is held.
    pub(crate) async fn statements(
        &self,
    ) -> Result<(LoginSettings, Vec<Vec<u8>>), FederationSiteError> {
        let now = SystemTime::now();
        let settings = crate::login_settings::in_force(self.storage.as_ref()).await?;
        let Some(held) = self.storage.site_enrollment().await? else {
            return Ok((settings, Vec::new()));
        };
        let accepted = self.accept(&held.certificate, &held.chain, now).await?;
        let mut statements = Vec::with_capacity(accepted.participant.mounts.len());
        for mount in &accepted.participant.mounts {
            statements.push(
                self.sealed_statement(&held, &accepted, mount, &settings, now)
                    .await?,
            );
        }
        Ok((settings, statements))
    }

    /// Mark the settings `published` as not taken by the platform: they stay
    /// in force here, and wait for the administrator's comparison before the
    /// site states them again. A rename since keeps the admission stated and
    /// is kept with the mark; settings changed since in what they admit, or
    /// already waiting, are left as they are: a newer revision owes its own
    /// publication.
    pub(crate) async fn not_accepted(
        &self,
        published: &LoginSettings,
    ) -> Result<(), FederationSiteError> {
        for _ in 0..WRITE_ATTEMPTS {
            // No row: the defaults were stated (`login_settings::in_force`),
            // and they are what is marked, written as the first row.
            let stored = self.storage.login_settings().await?;
            let held = stored.clone().unwrap_or_default();
            if held.pending_comparison.is_some() || !held.same_admission(published) {
                return Ok(());
            }
            let marked = LoginSettings {
                pending_comparison: Some(PendingComparison {
                    reason: ComparisonReason::NotAccepted,
                    platform: None,
                }),
                ..held.clone()
            };
            let audit = AuditEntry::system("site_admission.not_accepted", "login_settings");
            if self
                .storage
                .set_login_settings(&marked, stored.as_ref(), audit.into())
                .await?
            {
                return Ok(());
            }
        }
        Err(FederationSiteError::Contended)
    }

    /// The statement of `mount` under the held certificate `held`, accepted
    /// as `accepted`, signed at `now` from the settings stored now.
    async fn signed(
        &self,
        held: SiteEnrollment,
        accepted: &AcceptedParticipant,
        mount: &Mount,
        now: SystemTime,
    ) -> Result<Vec<u8>, FederationSiteError> {
        let settings = crate::login_settings::in_force(self.storage.as_ref()).await?;
        self.sealed_statement(&held, accepted, mount, &settings, now)
            .await
    }

    /// The statement of `mount` stating `settings`, signed at `now`; refused
    /// while the settings wait for comparison with the platform's record, so
    /// neither an administrator's read nor a publication states settings
    /// the administrator has not confirmed.
    async fn sealed_statement(
        &self,
        held: &SiteEnrollment,
        accepted: &AcceptedParticipant,
        mount: &Mount,
        settings: &LoginSettings,
        now: SystemTime,
    ) -> Result<Vec<u8>, FederationSiteError> {
        if settings.pending_comparison.is_some() {
            return Err(FederationSiteError::AwaitingComparison);
        }
        let second = |at: SystemTime| {
            at.duration_since(SystemTime::UNIX_EPOCH)
                .ok()
                .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
                .ok_or_else(|| FederationSiteError::Key("a time outside the epoch".into()))
        };
        let mut admitted_sources: Vec<uuid::Uuid> = settings
            .admitted_sources
            .as_slice()
            .iter()
            .map(|id| id.into_uuid())
            .collect();
        admitted_sources.sort_unstable();
        let statement = Admission {
            recipient_org: accepted.participant.organization.into_uuid(),
            site: accepted.participant.site.into_uuid(),
            mount: mount.clone(),
            revision: settings.revision,
            allow_personal_profiles: settings.allow_personal_profiles,
            allow_foreign_corporate_profiles: settings.allow_foreign_corporate_profiles,
            admitted_sources,
            not_before: second(now)?,
            // No longer than the certificate and its path stand.
            not_after: second(accepted.until)?,
            certificate: held.certificate.clone(),
            chain: held.chain.clone(),
        };
        let key = self.key().await?;
        sealed(&statement.payload(), |input| {
            Ok::<_, FederationSiteError>(key.sign(input))
        })
    }
}

#[async_trait::async_trait]
impl sid_authn::federated_entry::EntrySigner for FederationSite {
    type Held = HeldAnswer;

    async fn disclosure_request(
        &self,
        entry: &sid_authn::federated_entry::SignedEntry<'_, HeldAnswer>,
    ) -> Result<sid_authn::federated_entry::SignedRequest, String> {
        self.sign_disclosure_request(entry)
            .await
            .map_err(|e| e.to_string())
    }
}

/// The audit of a certificate the provisioning host `actor` holds for the
/// site.
fn provisioned_audit(actor: &str) -> AuditEntry {
    AuditEntry::machine(actor, "federation_site.hold_enrollment", "site_enrollment")
}

/// Delivers the site's statements to the platform its build names, as the
/// login settings and the held certificate stand when the work runs: a
/// later change owes its own delivery, and a lost one is tried again.
/// Delivery never gates the site: it enforces its own settings meanwhile.
pub struct AdmissionPublications {
    kind: WorkKind,
    /// The site and the transport to its platform; none for a host that
    /// runs no federation site, whose owed publications have nobody to tell.
    site: Option<(Arc<FederationSite>, Arc<dyn AdmissionPublisher>)>,
}

impl AdmissionPublications {
    /// Publications of `site`'s statements over `publisher`; none for a
    /// build that names no platform.
    pub fn new(site: Arc<FederationSite>, publisher: Option<Arc<dyn AdmissionPublisher>>) -> Self {
        Self::with(publisher.map(|publisher| (site, publisher)))
    }

    /// The publications of a host that runs no federation site: every login
    /// settings change still owes one, and each ends publishing nothing. A
    /// site enrolled later owes its own publication with its certificate.
    pub fn without_site() -> Self {
        Self::with(None)
    }

    fn with(site: Option<(Arc<FederationSite>, Arc<dyn AdmissionPublisher>)>) -> Self {
        Self {
            kind: WorkKind::new(SITE_ADMISSION_PUBLICATION_KIND)
                .expect("the publication kind is valid"),
            site,
        }
    }
}

/// The delays between attempts: soon after a blip, then hourly while the
/// platform stays away.
const PUBLICATION_RETRIES: RetrySchedule = RetrySchedule::new(&[
    Duration::from_secs(10),
    Duration::from_secs(60),
    Duration::from_secs(300),
    Duration::from_secs(900),
    Duration::from_secs(3600),
]);

#[async_trait::async_trait]
impl WorkHandler for AdmissionPublications {
    fn kind(&self) -> &WorkKind {
        &self.kind
    }

    fn retry_schedule(&self) -> RetrySchedule {
        PUBLICATION_RETRIES
    }

    fn on_dead(&self, _work: &ClaimedWork, _error: &str) -> Option<NewWork> {
        None
    }

    async fn handle(&self, _work: &ClaimedWork) -> WorkOutcome {
        let Some((site, publisher)) = &self.site else {
            return WorkOutcome::Done(Some("no platform to publish to".into()));
        };
        let (settings, statements) = match site.statements().await {
            Ok(owed) => owed,
            Err(e) if e.undecided() => return WorkOutcome::Retry(e.to_string()),
            // Settings waiting for comparison are stated by the publication
            // their confirmation owes; a certificate that no longer stands
            // has nothing to state, and a renewal held later owes its own.
            Err(e) => return WorkOutcome::Done(Some(format!("nothing to publish: {e}"))),
        };
        if statements.is_empty() {
            return WorkOutcome::Done(Some("not enrolled".into()));
        }
        for statement in &statements {
            match publisher.publish(statement).await {
                Ok(Published::Held) => {}
                // The platform holds a newer revision, or other conditions
                // at this one: these settings are not what it holds, and
                // neither stating them again nor a higher revision chosen
                // here can make them so. They stay in force; the site
                // states nothing more until the administrator compares
                // them with the platform's record.
                Ok(answer @ (Published::Superseded | Published::RevisionConflict)) => {
                    return match site.not_accepted(&settings).await {
                        Ok(()) => WorkOutcome::Done(Some(format!(
                            "revision {} not accepted: {answer:?}",
                            settings.revision
                        ))),
                        Err(e) => WorkOutcome::Retry(e.to_string()),
                    };
                }
                Err(PublishError::Unavailable(why)) => return WorkOutcome::Retry(why),
                Err(PublishError::Refused(why)) => return WorkOutcome::Permanent(why),
            }
        }
        WorkOutcome::Done(Some(format!("{} entries published", statements.len())))
    }
}

#[cfg(test)]
pub(crate) mod tests;
