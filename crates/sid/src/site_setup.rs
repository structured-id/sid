// SPDX-License-Identifier: AGPL-3.0-only
//! Setting an empty installation up as a site of an existing organization.
//!
//! In plain words: an organization the platform already knows may run a
//! further installation, or may have lost the whole store of one, with no
//! copy to restore. Instead of starting as a new organization, the empty
//! installation makes a site key, shows the public half and the address it
//! is entered at, and waits. The organization's manager has the platform
//! certify that key: for a new site, which the platform gives an identifier,
//! or for the lost one, which replaces and revokes the lost key's
//! certificate. Given that certificate, the installation checks it is
//! current, for the chosen organization, its key and its address, and only
//! then takes that organization as its own. Until then nothing else is
//! created: no organization, issuer or administrator claim.
//!
//! The two differ in what stood before. A lost site has an admission the
//! platform still holds, so its settings admit nobody until its
//! administrator compared them with it. A new site has none: it states whom
//! it admits as any newly enrolled site does.
//!
//! The certificate is not trusted for what it says alone: its path to the
//! platform and its status are verified as every participant certificate is,
//! so a replaced or revoked one leaves the installation in setup.

use std::sync::Arc;
use std::time::SystemTime;

use sid_core::models::{
    AcceptedAdmission, AdmissionPublication, AuditEntry, ComparisonReason, EntryAdmission,
    InstanceSecret, LoginSettings, MutationContext, OrgId, OrgStatus, Organization,
    PendingComparison, PlatformAdmissions, SiteEnrollment,
};
use sid_fed::participant::{Mount, Participant, key_record};
use sid_fed::recipient::{PresentedIdentities, RecipientError};
use sid_fed::site_key::SiteKey;
use sid_keys::KeyManager;
use sid_plugin::storage::StorageBackend;
use url::Url;

use crate::federation_site::EnrollmentRequest;

/// What an empty installation is given by its host to become a site of an
/// existing organization.
#[derive(Clone)]
pub struct SiteSetup {
    /// Verifies participant certificates on the platform's paths, under the
    /// installation's status policy.
    pub participants: Arc<dyn PresentedIdentities>,
    /// The organization chosen in setup: the certificate must be of its
    /// site, or nothing is taken as own.
    pub organization: OrgId,
    /// Which of the organization's sites this installation becomes.
    pub site: SetupSite,
    /// The exact entries the site is certified at: a new site's as chosen,
    /// a registered site's as the platform's registration records them. The
    /// certificate must list exactly these, and each must be one this
    /// installation serves. An entry this host is not configured to serve
    /// leaves setup unfinished until its owner configures it.
    pub mounts: Vec<Mount>,
    /// The certificate the platform issued for this installation's new key,
    /// when the organization's manager has obtained it; none to prepare the
    /// key and show what the manager needs.
    pub certificate: Option<SiteCertificate>,
}

/// Which site of the chosen organization an empty installation becomes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupSite {
    /// A site the organization adds: the platform assigns its identifier
    /// with the certificate, and holds no admission of it yet.
    New,
    /// A registered site whose installation lost its store, resumed under
    /// its identifier: the certificate must be this site's.
    Registered {
        site: uuid::Uuid,
        /// What the platform last accepted at each entry of the site, as
        /// the manager read it from the platform; none while not brought.
        /// It is compared with the settings before the administrator
        /// confirms them, and proves nothing and admits nobody.
        admissions: Option<RecordedAdmissions>,
    },
}

/// The platform's record of what it last accepted from one site, per exact
/// entry, as the organization's manager read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedAdmissions {
    pub organization: OrgId,
    pub site: uuid::Uuid,
    pub entries: Vec<RecordedEntry>,
}

/// One entry of a [`RecordedAdmissions`]: the statement the platform last
/// accepted there, or none when the platform confirmed it accepted none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedEntry {
    pub mount: String,
    pub statement: Option<Vec<u8>>,
}

/// The organization and site a verified participant certificate names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CertifiedSite {
    pub(crate) organization: OrgId,
    pub(crate) site: uuid::Uuid,
}

/// A participant certificate as the platform issued it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteCertificate {
    /// The certificate (DER).
    pub certificate: Vec<u8>,
    /// The certificates above it, nearest first (DER).
    pub chain: Vec<Vec<u8>>,
}

/// Why an installation is not set up as the chosen site (yet).
#[derive(Debug, thiserror::Error)]
pub enum SiteSetupError {
    /// No certificate for the new key yet: the manager has the platform
    /// certify what this request names.
    #[error(
        "site setup: have the organization's manager certify this site's new key \
         (publish {} at _sid-fed under the organization's verified domain) for the \
         addresses {}",
        .0.key_record,
        mounts(&.0.mounts)
    )]
    Pending(Box<EnrollmentRequest>),
    /// The certificate is not a current one of an enrolled site, or its
    /// status could not be established now.
    #[error("site setup: the certificate is refused: {0}")]
    Refused(#[source] RecipientError),
    /// The certificate certifies another key than the one prepared here.
    #[error("site setup: the certificate is for another key than this installation's")]
    AnotherKey,
    /// The certificate lists other addresses than the ones chosen in setup.
    #[error("site setup: the certificate lists {certified}, the site is set up at {chosen}")]
    OtherMounts { certified: String, chosen: String },
    /// The site is entered at addresses this installation is not configured
    /// to serve: its owner configures them before setup continues.
    #[error(
        "site setup: the site is entered at {unserved}, which this installation \
         does not serve (it serves {served})"
    )]
    NotServed { unserved: String, served: String },
    /// Setup named no entry of the site, or one entry twice.
    #[error("site setup: the site's entries must be named, each once")]
    NoEntries,
    /// The certificate is of a site of another organization than the chosen
    /// one.
    #[error("site setup: the certificate is for organization {certified}, not {selected}")]
    NotTheSelectedOrganization { certified: OrgId, selected: OrgId },
    /// The certificate is of another site of the organization than the
    /// registered one chosen.
    #[error("site setup: the certificate is for site {certified}, not the selected {selected}")]
    NotTheSelectedSite {
        certified: uuid::Uuid,
        selected: uuid::Uuid,
    },
    /// The platform's record brought in setup is not the selected site's.
    #[error("site setup: {0}")]
    Record(#[from] RecordError),
    /// The certificate names a value that is not an organization identifier.
    #[error("site setup: the certificate names no organization")]
    NoOrganization,
    /// The installation's root is no address a site can be entered at.
    #[error("site setup: {0} is not an address a site is entered at")]
    NotAMount(String),
    /// The store holds an organization other than the certified one.
    #[error("site setup: the store already holds organization {0}")]
    AnotherOrganization(OrgId),
    /// The site key could not be made, opened or used.
    #[error("site setup: site key: {0}")]
    Key(String),
    /// The store failed.
    #[error("site setup: {0}")]
    Store(#[from] sid_core::Error),
}

/// Why the platform's record of a site is not taken for comparison.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// The record is of another organization or site.
    #[error("the platform's record is of another site")]
    AnotherSite,
    /// The record names other entries than the site's certificate lists: an
    /// incomplete record is not the platform's absence of statements.
    #[error("the platform's record names {recorded}, the certificate lists {certified}")]
    OtherMounts { recorded: String, certified: String },
    /// A statement of the record is not that site's statement of that entry
    /// as it signed it.
    #[error("the platform's statement for {mount} is refused: {reason}")]
    Refused { mount: String, reason: String },
}

fn mounts(mounts: &[Mount]) -> String {
    mounts
        .iter()
        .map(Mount::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The site `participant` certifies, when it is the one `setup` chose: the
/// choice, not the certificate alone, names whose site this installation is.
/// Only a new site's identifier is the certificate's to name.
fn certified_as_selected(
    participant: &Participant,
    setup: &SiteSetup,
) -> Result<CertifiedSite, SiteSetupError> {
    let organization =
        OrgId::from_uuid(participant.organization).map_err(|_| SiteSetupError::NoOrganization)?;
    if organization != setup.organization {
        return Err(SiteSetupError::NotTheSelectedOrganization {
            certified: organization,
            selected: setup.organization,
        });
    }
    match &setup.site {
        SetupSite::Registered { site, .. } if *site != participant.site => {
            Err(SiteSetupError::NotTheSelectedSite {
                certified: participant.site,
                selected: *site,
            })
        }
        SetupSite::New | SetupSite::Registered { .. } => Ok(CertifiedSite {
            organization,
            site: participant.site,
        }),
    }
}

/// Keep the platform's record `recorded` brought in setup after the
/// recovered organization was stored, while the settings still wait for
/// comparison: it is checked against the certificate held, as at recovery.
/// Settings that wait for nothing leave a record left in setup unused; the
/// organization stored is never changed.
async fn keep_record_of_recovered(
    storage: &dyn StorageBackend,
    keys: &dyn KeyManager,
    served: &[Mount],
    setup: &SiteSetup,
    organization: &Organization,
    recorded: &RecordedAdmissions,
) -> Result<(), SiteSetupError> {
    let waits = storage
        .login_settings()
        .await?
        .is_some_and(|settings| settings.pending_comparison.is_some());
    if !waits {
        return Ok(());
    }
    let Some(held) = storage.site_enrollment().await? else {
        return Err(SiteSetupError::Store(sid_core::Error::Storage(
            "the recovered site holds no certificate to check the platform's record against".into(),
        )));
    };
    let key = site_key(storage, keys).await?;
    let public_key = key
        .public_key()
        .map_err(|e| SiteSetupError::Key(e.to_string()))?;
    let entries = served_entries(&setup.mounts, served)?;
    let certificate = SiteCertificate {
        certificate: held.certificate.clone(),
        chain: held.chain.clone(),
    };
    let participant = accept(
        storage,
        setup.participants.as_ref(),
        &certificate,
        &public_key,
        &entries,
    )
    .await?;
    // The held certificate certifies the selected site of the stored
    // organization, as at the first open.
    let certified = certified_as_selected(&participant, setup)?;
    if certified.organization != organization.id {
        return Err(SiteSetupError::AnotherOrganization(organization.id));
    }
    let platform = platform_record(
        setup.participants.as_ref(),
        certified,
        &held.certificate,
        &participant.mounts,
        recorded,
    )
    .await?;
    match crate::federation_site::keep_platform_record(storage, &held, Some(platform), || {
        audit("site_setup.keep_platform_record", "login_settings")
    })
    .await?
    {
        crate::federation_site::RecordKept::Kept
        | crate::federation_site::RecordKept::NothingWaits => Ok(()),
        crate::federation_site::RecordKept::AnotherEnrollment => {
            Err(SiteSetupError::Store(sid_core::Error::Storage(
                "another certificate was held while the platform's record was kept; open again"
                    .into(),
            )))
        }
    }
}

/// The installation's organization, taken from the certified site when the
/// store holds none yet. A store that already holds an organization keeps
/// it: setup never changes the owner of an initialized installation.
/// `served` are the addresses the host's trusted configuration binds for
/// the installation's own organization, each its issuer's entry mount as
/// FederationSite::served defines it; the chosen entries never stand in for
/// them.
pub(crate) async fn set_up(
    storage: &dyn StorageBackend,
    keys: &dyn KeyManager,
    served: &[Mount],
    setup: &SiteSetup,
) -> Result<Organization, SiteSetupError> {
    if let Some(organization) = storage.instance_organization().await? {
        if organization.id != setup.organization {
            tracing::warn!(
                organization = %organization.id,
                selected = %setup.organization,
                "site setup is not applied: the installation already has another organization"
            );
        }
        if let SetupSite::Registered {
            admissions: Some(recorded),
            ..
        } = &setup.site
        {
            keep_record_of_recovered(storage, keys, served, setup, &organization, recorded).await?;
        }
        return Ok(organization);
    }
    let key = site_key(storage, keys).await?;
    let public_key = key
        .public_key()
        .map_err(|e| SiteSetupError::Key(e.to_string()))?;
    let entries = served_entries(&setup.mounts, served)?;
    // A certificate held before an interruption completes the setup as a
    // newly given one would: it is accepted again now.
    let held = storage.site_enrollment().await?;
    let Some(certificate) = setup.certificate.clone().or_else(|| {
        held.as_ref().map(|held| SiteCertificate {
            certificate: held.certificate.clone(),
            chain: held.chain.clone(),
        })
    }) else {
        return Err(SiteSetupError::Pending(Box::new(EnrollmentRequest {
            key_record: key_record(&public_key),
            public_key,
            mounts: entries,
        })));
    };
    let participant = accept(
        storage,
        setup.participants.as_ref(),
        &certificate,
        &public_key,
        &entries,
    )
    .await?;
    let certified = certified_as_selected(&participant, setup)?;

    let enrollment = SiteEnrollment {
        certificate: certificate.certificate,
        chain: certificate.chain,
    };
    let mut hold = MutationContext::from(audit("site_setup.hold_certificate", "site_enrollment"));
    let (platform, recovered) = match &setup.site {
        // The platform holds no admission of a new site: it is owed the
        // site's statements as with any first enrollment.
        SetupSite::New => {
            hold.work
                .push(AdmissionPublication::Enrollment(&enrollment).work());
            (None, false)
        }
        // Settings that admit nobody and wait for the administrator's
        // comparison with the platform's record, before anything could open
        // an entry. No publication is owed: the site states whom it admits
        // only once its administrator confirmed the settings.
        SetupSite::Registered { admissions, .. } => {
            let platform = match admissions {
                Some(recorded) => Some(
                    platform_record(
                        setup.participants.as_ref(),
                        certified,
                        &enrollment.certificate,
                        &participant.mounts,
                        recorded,
                    )
                    .await?,
                ),
                None => None,
            };
            wait_for_comparison(storage).await?;
            (platform, true)
        }
    };

    // The certificate next: an interruption before the organization is
    // stored resumes from it.
    let changed = held.as_ref() != Some(&enrollment);
    if changed {
        let stored = storage
            .set_site_enrollment(&enrollment, held.as_ref(), hold)
            .await?;
        // Another replica held a certificate meanwhile: it is accepted
        // again on the next open, whichever stands.
        if !stored {
            return Err(SiteSetupError::Store(sid_core::Error::Storage(
                "the site enrollment changed during setup; open again".into(),
            )));
        }
    }
    // The record is kept with the certificate it was checked against: a
    // record brought now replaces the one kept, another certificate drops
    // it, and a resumed setup without one keeps what stands.
    if platform.is_some() || changed {
        use crate::federation_site::RecordKept;
        let kept =
            crate::federation_site::keep_platform_record(storage, &enrollment, platform, || {
                audit("site_setup.keep_platform_record", "login_settings")
            })
            .await?;
        match kept {
            RecordKept::Kept => {}
            // A new site's settings wait for nothing: there is no record.
            RecordKept::NothingWaits if !recovered => {}
            RecordKept::NothingWaits | RecordKept::AnotherEnrollment => {
                return Err(SiteSetupError::Store(sid_core::Error::Storage(format!(
                    "the platform's record could not be kept ({kept:?}); open again"
                ))));
            }
        }
    }
    // The certificate proves the organization, the site, its key and its
    // entries, nothing else about the organization: neither its kind nor a
    // domain is taken from where this site is served.
    let organization = Organization {
        id: certified.organization,
        org_type: None,
        status: OrgStatus::Active,
        canonical_domain: None,
        created_at: jiff::Timestamp::now(),
    };
    let action = if recovered {
        "organization.recovered"
    } else {
        "organization.site_added"
    };
    storage
        .insert_instance_organization(
            &organization,
            audit(action, &organization.id.to_string()).into(),
        )
        .await?;
    let stored = storage.instance_organization().await?.ok_or_else(|| {
        sid_core::Error::Storage("organization missing right after site setup".into())
    })?;
    if stored.id != certified.organization {
        return Err(SiteSetupError::AnotherOrganization(stored.id));
    }
    tracing::info!(
        organization = %certified.organization,
        site = %certified.site,
        recovered,
        "installation set up as the organization's federation site"
    );
    Ok(stored)
}

/// The platform's record `recorded` of the `site` whose
/// `certificate` (DER) lists `certified`, checked for comparison: of that
/// organization and site, naming exactly those entries, each statement that
/// site's own statement of that entry as it signed it. Its conditions are
/// read, nothing more, and it stands only while that certificate is held.
pub(crate) async fn platform_record(
    participants: &dyn PresentedIdentities,
    site: CertifiedSite,
    certificate: &[u8],
    certified: &[Mount],
    recorded: &RecordedAdmissions,
) -> Result<PlatformAdmissions, RecordError> {
    if recorded.organization != site.organization || recorded.site != site.site {
        return Err(RecordError::AnotherSite);
    }
    let mut recorded_mounts: Vec<&str> =
        recorded.entries.iter().map(|e| e.mount.as_str()).collect();
    recorded_mounts.sort_unstable();
    let mut certified: Vec<&str> = certified.iter().map(Mount::as_str).collect();
    certified.sort_unstable();
    if recorded_mounts != certified {
        return Err(RecordError::OtherMounts {
            recorded: recorded_mounts.join(", "),
            certified: certified.join(", "),
        });
    }
    let mut entries = Vec::with_capacity(recorded.entries.len());
    for entry in &recorded.entries {
        let refused = |reason: String| RecordError::Refused {
            mount: entry.mount.clone(),
            reason,
        };
        let accepted = match &entry.statement {
            None => None,
            Some(statement) => {
                let read = participants
                    .read_recorded_admission(statement)
                    .await
                    .map_err(|e| refused(e.to_string()))?
                    .admission;
                if read.recipient_org != site.organization.into_uuid()
                    || read.site != site.site
                    || read.mount.as_str() != entry.mount
                {
                    return Err(refused("it is another site's or entry's".into()));
                }
                let sources = read
                    .admitted_sources
                    .iter()
                    .map(|id| OrgId::from_uuid(*id))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| refused("it names a source that is no organization".into()))?;
                Some(AcceptedAdmission {
                    revision: read.revision,
                    allow_personal_profiles: read.allow_personal_profiles,
                    allow_foreign_corporate_profiles: read.allow_foreign_corporate_profiles,
                    admitted_sources: sources.try_into().map_err(
                        |e: sid_core::models::login_settings::TooManySources| {
                            refused(e.to_string())
                        },
                    )?,
                })
            }
        };
        entries.push(EntryAdmission {
            mount: entry.mount.clone(),
            accepted,
        });
    }
    PlatformAdmissions::new(certificate, entries).map_err(|e| RecordError::Refused {
        mount: String::new(),
        reason: e.to_string(),
    })
}

/// Store settings that admit nobody and wait for comparison as a recovered
/// site's, with no record yet: the record is kept only once the certificate
/// it was checked against is held. Settings stored before an interruption
/// keep waiting as they are.
async fn wait_for_comparison(storage: &dyn StorageBackend) -> Result<(), SiteSetupError> {
    let held = storage.login_settings().await?;
    if held.is_some() {
        return Ok(());
    }
    let waiting = LoginSettings {
        pending_comparison: Some(PendingComparison {
            reason: ComparisonReason::Recovered,
            platform: None,
        }),
        ..LoginSettings::default()
    };
    if !storage
        .set_login_settings(
            &waiting,
            held.as_ref(),
            audit("site_setup.wait_for_comparison", "login_settings").into(),
        )
        .await?
    {
        return Err(SiteSetupError::Store(sid_core::Error::Storage(
            "the login settings changed during site setup; open again".into(),
        )));
    }
    Ok(())
}

/// Whether the store is part way through a site setup: no organization yet,
/// and a site key prepared or a certificate held. Any other installation
/// makes its site key only once it has an organization, so either without
/// one is a setup's. Such a store is never provisioned as a new
/// organization.
pub(crate) async fn unfinished(storage: &dyn StorageBackend) -> Result<bool, sid_core::Error> {
    if storage.instance_organization().await?.is_some() {
        return Ok(false);
    }
    Ok(storage.site_enrollment().await?.is_some()
        || storage
            .get_instance_secret(InstanceSecret::FederationSiteKey)
            .await?
            .is_some())
}

/// The site key, made and sealed on first use, as the federation site keeps
/// it: a restart resumes the same pending key.
async fn site_key(
    storage: &dyn StorageBackend,
    keys: &dyn KeyManager,
) -> Result<SiteKey, SiteSetupError> {
    let sealed = sid_authn::instance_secret::load_or_create(
        storage,
        keys,
        InstanceSecret::FederationSiteKey,
        SiteKey::generate,
    )
    .await
    .map_err(|e| match e {
        sid_authn::instance_secret::InstanceSecretError::Storage(e) => SiteSetupError::Store(e),
        other => SiteSetupError::Key(other.to_string()),
    })?;
    SiteKey::read(&sealed).map_err(|e| SiteSetupError::Key(e.to_string()))
}

/// The address an installation provisioned at `root` is entered at: its
/// base issuer's, whose entry mount is its canonical URL
/// (`sid_authn::issuer::entry_mount` of a root-addressed issuer).
pub(crate) fn base_issuer_entry(root: &Url) -> Result<Mount, SiteSetupError> {
    let url = sid_authn::issuer::base_issuer_url(root)
        .map_err(|_| SiteSetupError::NotAMount(root.to_string()))?;
    Mount::parse(&url).ok_or(SiteSetupError::NotAMount(url))
}

/// The site's entries `chosen` in setup, sorted, once each is confirmed
/// served: one of `served`, what this host's configuration serves. Setup
/// names the set; serving it is this host's own configuration, never
/// inferred from the choice, a registration or a certificate.
fn served_entries(chosen: &[Mount], served: &[Mount]) -> Result<Vec<Mount>, SiteSetupError> {
    let mut entries = chosen.to_vec();
    entries.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    entries.dedup();
    if entries.is_empty() || entries.len() != chosen.len() {
        return Err(SiteSetupError::NoEntries);
    }
    let unserved: Vec<Mount> = entries
        .iter()
        .filter(|entry| !served.contains(entry))
        .cloned()
        .collect();
    if !unserved.is_empty() {
        return Err(SiteSetupError::NotServed {
            unserved: mounts(&unserved),
            served: mounts(served),
        });
    }
    Ok(entries)
}

/// `certificate` accepted now as the current certificate of an enrolled
/// site for `public_key`, entered exactly at the chosen `entries`.
async fn accept(
    storage: &dyn StorageBackend,
    participants: &dyn PresentedIdentities,
    certificate: &SiteCertificate,
    public_key: &[u8],
    entries: &[Mount],
) -> Result<Participant, SiteSetupError> {
    let policy = crate::login_settings::in_force(storage)
        .await?
        .status_policy;
    let accepted = participants
        .accept_participant(
            &certificate.certificate,
            &certificate.chain,
            &policy,
            SystemTime::now(),
        )
        .await
        .map_err(SiteSetupError::Refused)?;
    if accepted.public_key != public_key {
        return Err(SiteSetupError::AnotherKey);
    }
    // Exactly the chosen entries: another could not be entered here, and one
    // missing would leave the site without it.
    let mut certified = accepted.participant.mounts.clone();
    certified.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    if certified != entries {
        return Err(SiteSetupError::OtherMounts {
            certified: mounts(&accepted.participant.mounts),
            chosen: mounts(entries),
        });
    }
    Ok(accepted.participant)
}

fn audit(action: &str, resource: &str) -> AuditEntry {
    AuditEntry::system(action, resource)
}

#[cfg(test)]
mod tests;
