// SPDX-License-Identifier: AGPL-3.0-only
//! Resuming a registered federation site on an empty store.
//!
//! In plain words: an installation that lost its whole store, with no copy
//! to restore, is still known to the platform as its organization's site.
//! Instead of starting as a new organization, it makes a new site key, shows
//! the public half and the address it is entered at, and waits. The
//! organization's manager has the platform certify that key for the same
//! site, which replaces and revokes the lost key's certificate. Given that
//! certificate, the installation checks it is current, for its key and its
//! address, and only then takes the organization and site it names as its
//! own. Until then nothing else is created: no organization, issuer or
//! administrator claim.
//!
//! The certificate is not trusted for what it says alone: its path to the
//! platform and its status are verified as every participant certificate is,
//! so a replaced or revoked one leaves the installation in recovery.

use std::sync::Arc;
use std::time::SystemTime;

use sid_core::models::{
    AcceptedAdmission, AuditEntry, ComparisonReason, EntryAdmission, InstanceSecret, LoginSettings,
    MutationContext, OrgId, OrgStatus, OrgType, Organization, PendingComparison,
    PlatformAdmissions, SiteEnrollment,
};
use sid_fed::participant::{Mount, Participant, key_record};
use sid_fed::recipient::{PresentedIdentities, RecipientError};
use sid_fed::site_key::SiteKey;
use sid_keys::KeyManager;
use sid_plugin::storage::StorageBackend;
use url::Url;

use crate::federation_site::EnrollmentRequest;

/// What an installation recovering its site is given by its host.
#[derive(Clone)]
pub struct SiteRecovery {
    /// Verifies participant certificates on the platform's paths, under the
    /// installation's status policy.
    pub participants: Arc<dyn PresentedIdentities>,
    /// The registered site chosen in setup from the platform's records: the
    /// certificate must be this site's, or nothing is taken as own.
    pub selected: SelectedSite,
    /// The exact entries of the selected site as the platform's registration
    /// records them, brought in setup: the new certificate must list exactly
    /// these, and each must be one this installation serves. A registered
    /// entry this host is not configured to serve leaves recovery
    /// unfinished until its owner configures it.
    pub mounts: Vec<Mount>,
    /// The certificate the platform issued for this installation's new key,
    /// when the organization's manager has obtained it; none to prepare the
    /// key and show what the manager needs.
    pub certificate: Option<SiteCertificate>,
    /// What the platform last accepted at each entry of the selected site,
    /// as the manager read it from the platform; none while not brought.
    /// It is compared with the settings before the administrator confirms
    /// them, and proves nothing and admits nobody.
    pub admissions: Option<RecordedAdmissions>,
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

/// The organization and site a recovery resumes, as the organization's
/// manager selected them from the platform's registration records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedSite {
    pub organization: OrgId,
    pub site: uuid::Uuid,
}

/// A participant certificate as the platform issued it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteCertificate {
    /// The certificate (DER).
    pub certificate: Vec<u8>,
    /// The certificates above it, nearest first (DER).
    pub chain: Vec<Vec<u8>>,
}

/// Why a site is not recovered (yet).
#[derive(Debug, thiserror::Error)]
pub enum SiteRecoveryError {
    /// No certificate for the new key yet: the manager has the platform
    /// certify what this request names.
    #[error(
        "site recovery: have the organization's manager certify this site's new key \
         (publish {} at _sid-fed under the organization's verified domain) for the \
         addresses {}",
        .0.key_record,
        mounts(&.0.mounts)
    )]
    Pending(Box<EnrollmentRequest>),
    /// The certificate is not a current one of an enrolled site, or its
    /// status could not be established now.
    #[error("site recovery: the certificate is refused: {0}")]
    Refused(#[source] RecipientError),
    /// The certificate certifies another key than the one prepared here.
    #[error("site recovery: the certificate is for another key than this installation's")]
    AnotherKey,
    /// The certificate lists other addresses than the selected site's
    /// registration.
    #[error(
        "site recovery: the certificate lists {certified}, the selected site is entered at {registered}"
    )]
    OtherMounts {
        certified: String,
        registered: String,
    },
    /// The selected site is registered at entries this installation is not
    /// configured to serve: its owner configures them before recovery
    /// continues.
    #[error(
        "site recovery: the selected site is entered at {unserved}, which this installation \
         does not serve (it serves {served})"
    )]
    NotServed { unserved: String, served: String },
    /// Setup named no entry of the selected site, or one entry twice.
    #[error("site recovery: the selected site's entries must be named, each once")]
    NoEntries,
    /// The certificate is of another organization or site than the one
    /// selected for recovery.
    #[error(
        "site recovery: the certificate is for site {certified_site} of {certified_organization}, \
         not the selected site {selected_site} of {selected_organization}"
    )]
    NotTheSelectedSite {
        certified_organization: uuid::Uuid,
        certified_site: uuid::Uuid,
        selected_organization: OrgId,
        selected_site: uuid::Uuid,
    },
    /// The platform's record brought in setup is not the selected site's.
    #[error("site recovery: {0}")]
    Record(#[from] RecordError),
    /// The certificate names a value that is not an organization identifier.
    #[error("site recovery: the certificate names no organization")]
    NoOrganization,
    /// The installation's root is no address a site can be entered at.
    #[error("site recovery: {0} is not an address a site is entered at")]
    NotAMount(String),
    /// The store holds an organization other than the certified one.
    #[error("site recovery: the store already holds organization {0}")]
    AnotherOrganization(OrgId),
    /// The site key could not be made, opened or used.
    #[error("site recovery: site key: {0}")]
    Key(String),
    /// The store failed.
    #[error("site recovery: {0}")]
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

/// The organization `participant` certifies, when it and its site are the
/// `selected` ones: the selection, not the certificate alone, names whose
/// site this installation is, on every open.
fn certified_as_selected(
    participant: &Participant,
    selected: SelectedSite,
) -> Result<OrgId, SiteRecoveryError> {
    let organization = OrgId::from_uuid(participant.organization)
        .map_err(|_| SiteRecoveryError::NoOrganization)?;
    if organization != selected.organization || participant.site != selected.site {
        return Err(SiteRecoveryError::NotTheSelectedSite {
            certified_organization: participant.organization,
            certified_site: participant.site,
            selected_organization: selected.organization,
            selected_site: selected.site,
        });
    }
    Ok(organization)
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
    recovery: &SiteRecovery,
    organization: &Organization,
    recorded: &RecordedAdmissions,
) -> Result<(), SiteRecoveryError> {
    let waits = storage
        .login_settings()
        .await?
        .is_some_and(|settings| settings.pending_comparison.is_some());
    if !waits {
        return Ok(());
    }
    let Some(held) = storage.site_enrollment().await? else {
        return Err(SiteRecoveryError::Store(sid_core::Error::Storage(
            "the recovered site holds no certificate to check the platform's record against".into(),
        )));
    };
    let key = site_key(storage, keys).await?;
    let public_key = key
        .public_key()
        .map_err(|e| SiteRecoveryError::Key(e.to_string()))?;
    let registered = registered_entries(&recovery.mounts, served)?;
    let certificate = SiteCertificate {
        certificate: held.certificate.clone(),
        chain: held.chain.clone(),
    };
    let participant = accept(
        storage,
        recovery.participants.as_ref(),
        &certificate,
        &public_key,
        &registered,
    )
    .await?;
    // The held certificate certifies the selected site of the stored
    // organization, as at the first open.
    let certified = certified_as_selected(&participant, recovery.selected)?;
    if certified != organization.id {
        return Err(SiteRecoveryError::AnotherOrganization(organization.id));
    }
    let platform = platform_record(
        recovery.participants.as_ref(),
        recovery.selected,
        &held.certificate,
        &participant.mounts,
        recorded,
    )
    .await?;
    match crate::federation_site::keep_platform_record(storage, &held, Some(platform), || {
        audit("site_recovery.keep_platform_record", "login_settings")
    })
    .await?
    {
        crate::federation_site::RecordKept::Kept
        | crate::federation_site::RecordKept::NothingWaits => Ok(()),
        crate::federation_site::RecordKept::AnotherEnrollment => {
            Err(SiteRecoveryError::Store(sid_core::Error::Storage(
                "another certificate was held while the platform's record was kept; open again"
                    .into(),
            )))
        }
    }
}

/// The installation's organization, resumed from the certified site when the
/// store holds none yet. A store that already holds an organization keeps
/// it: recovery never changes the owner of an initialized installation.
/// `served` are the addresses the host's trusted configuration binds for
/// the installation's own organization, each its issuer's entry mount as
/// FederationSite::served defines it; the registration never stands in for
/// them.
pub(crate) async fn recover(
    storage: &dyn StorageBackend,
    keys: &dyn KeyManager,
    root: &Url,
    served: &[Mount],
    recovery: &SiteRecovery,
) -> Result<Organization, SiteRecoveryError> {
    if let Some(organization) = storage.instance_organization().await? {
        if let Some(recorded) = &recovery.admissions {
            keep_record_of_recovered(storage, keys, served, recovery, &organization, recorded)
                .await?;
        }
        return Ok(organization);
    }
    let key = site_key(storage, keys).await?;
    let public_key = key
        .public_key()
        .map_err(|e| SiteRecoveryError::Key(e.to_string()))?;
    let registered = registered_entries(&recovery.mounts, served)?;
    // A certificate held before an interruption completes the recovery as
    // a newly given one would: it is accepted again now.
    let held = storage.site_enrollment().await?;
    let Some(certificate) = recovery.certificate.clone().or_else(|| {
        held.as_ref().map(|held| SiteCertificate {
            certificate: held.certificate.clone(),
            chain: held.chain.clone(),
        })
    }) else {
        return Err(SiteRecoveryError::Pending(Box::new(EnrollmentRequest {
            key_record: key_record(&public_key),
            public_key,
            mounts: registered,
        })));
    };
    let participant = accept(
        storage,
        recovery.participants.as_ref(),
        &certificate,
        &public_key,
        &registered,
    )
    .await?;
    let organization_id = certified_as_selected(&participant, recovery.selected)?;

    // Settings that admit nobody and wait for the administrator's comparison
    // with the platform's record, before anything could open an entry.
    let platform = match &recovery.admissions {
        Some(recorded) => Some(
            platform_record(
                recovery.participants.as_ref(),
                recovery.selected,
                &certificate.certificate,
                &participant.mounts,
                recorded,
            )
            .await?,
        ),
        None => None,
    };
    wait_for_comparison(storage).await?;

    // The certificate next, owing no publication: the site states whom it
    // admits only once its administrator confirmed the settings. An
    // interruption before the organization is stored resumes from it.
    let enrollment = SiteEnrollment {
        certificate: certificate.certificate,
        chain: certificate.chain,
    };
    let changed = held.as_ref() != Some(&enrollment);
    if changed {
        let stored = storage
            .set_site_enrollment(
                &enrollment,
                held.as_ref(),
                MutationContext::from(audit("site_recovery.hold_certificate", "site_enrollment")),
            )
            .await?;
        // Another replica held a certificate meanwhile: it is accepted
        // again on the next open, whichever stands.
        if !stored {
            return Err(SiteRecoveryError::Store(sid_core::Error::Storage(
                "the site enrollment changed during recovery; open again".into(),
            )));
        }
    }
    // The record is kept with the certificate it was checked against: a
    // record brought now replaces the one kept, another certificate drops
    // it, and a resumed recovery without one keeps what stands.
    if platform.is_some() || changed {
        let kept =
            crate::federation_site::keep_platform_record(storage, &enrollment, platform, || {
                audit("site_recovery.keep_platform_record", "login_settings")
            })
            .await?;
        if kept != crate::federation_site::RecordKept::Kept {
            return Err(SiteRecoveryError::Store(sid_core::Error::Storage(format!(
                "the platform's record could not be kept ({kept:?}); open again"
            ))));
        }
    }
    let organization = Organization {
        id: organization_id,
        org_type: OrgType::Community,
        status: OrgStatus::Active,
        canonical_domain: root.host_str().map(str::to_ascii_lowercase),
        created_at: jiff::Timestamp::now(),
    };
    storage
        .insert_instance_organization(
            &organization,
            audit("organization.recovered", &organization.id.to_string()).into(),
        )
        .await?;
    let stored = storage.instance_organization().await?.ok_or_else(|| {
        sid_core::Error::Storage("organization missing right after recovery".into())
    })?;
    if stored.id != organization_id {
        return Err(SiteRecoveryError::AnotherOrganization(stored.id));
    }
    tracing::info!(
        organization = %organization_id,
        site = %participant.site,
        "federation site recovered with a new key"
    );
    Ok(stored)
}

/// The platform's record `recorded` of the site `selected` whose
/// `certificate` (DER) lists `certified`, checked for comparison: of that
/// organization and site, naming exactly those entries, each statement that
/// site's own statement of that entry as it signed it. Its conditions are
/// read, nothing more, and it stands only while that certificate is held.
pub(crate) async fn platform_record(
    participants: &dyn PresentedIdentities,
    selected: SelectedSite,
    certificate: &[u8],
    certified: &[Mount],
    recorded: &RecordedAdmissions,
) -> Result<PlatformAdmissions, RecordError> {
    if recorded.organization != selected.organization || recorded.site != selected.site {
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
                if read.recipient_org != selected.organization.into_uuid()
                    || read.site != selected.site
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
async fn wait_for_comparison(storage: &dyn StorageBackend) -> Result<(), SiteRecoveryError> {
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
            audit("site_recovery.wait_for_comparison", "login_settings").into(),
        )
        .await?
    {
        return Err(SiteRecoveryError::Store(sid_core::Error::Storage(
            "the login settings changed during recovery; open again".into(),
        )));
    }
    Ok(())
}

/// Whether the store is part way through a recovery: no organization yet,
/// and a site key prepared or a certificate held. An installation makes its
/// site key only once it has an organization, so either without one is a
/// recovery's. Such a store is never provisioned as a new organization.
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
) -> Result<SiteKey, SiteRecoveryError> {
    let sealed = sid_authn::instance_secret::load_or_create(
        storage,
        keys,
        InstanceSecret::FederationSiteKey,
        SiteKey::generate,
    )
    .await
    .map_err(|e| match e {
        sid_authn::instance_secret::InstanceSecretError::Storage(e) => SiteRecoveryError::Store(e),
        other => SiteRecoveryError::Key(other.to_string()),
    })?;
    SiteKey::read(&sealed).map_err(|e| SiteRecoveryError::Key(e.to_string()))
}

/// The address an installation provisioned at `root` is entered at: its
/// base issuer's, whose entry mount is its canonical URL
/// (`sid_authn::issuer::entry_mount` of a root-addressed issuer).
pub(crate) fn base_issuer_entry(root: &Url) -> Result<Mount, SiteRecoveryError> {
    let url = sid_authn::issuer::base_issuer_url(root)
        .map_err(|_| SiteRecoveryError::NotAMount(root.to_string()))?;
    Mount::parse(&url).ok_or(SiteRecoveryError::NotAMount(url))
}

/// The selected site's registered entries `registered`, sorted, once each
/// is confirmed served: one of `served`, what this host's configuration
/// serves. The registration names the set; serving it is this host's own
/// configuration, never inferred from the registration or a certificate.
fn registered_entries(
    registered: &[Mount],
    served: &[Mount],
) -> Result<Vec<Mount>, SiteRecoveryError> {
    let mut entries = registered.to_vec();
    entries.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    entries.dedup();
    if entries.is_empty() || entries.len() != registered.len() {
        return Err(SiteRecoveryError::NoEntries);
    }
    let unserved: Vec<Mount> = entries
        .iter()
        .filter(|entry| !served.contains(entry))
        .cloned()
        .collect();
    if !unserved.is_empty() {
        return Err(SiteRecoveryError::NotServed {
            unserved: mounts(&unserved),
            served: mounts(served),
        });
    }
    Ok(entries)
}

/// `certificate` accepted now as the current certificate of an enrolled
/// site for `public_key`, entered exactly at the `registered` entries.
async fn accept(
    storage: &dyn StorageBackend,
    participants: &dyn PresentedIdentities,
    certificate: &SiteCertificate,
    public_key: &[u8],
    registered: &[Mount],
) -> Result<Participant, SiteRecoveryError> {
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
        .map_err(SiteRecoveryError::Refused)?;
    if accepted.public_key != public_key {
        return Err(SiteRecoveryError::AnotherKey);
    }
    // Exactly the registered entries: another could not be entered here,
    // and one missing would not be recovered.
    let mut certified = accepted.participant.mounts.clone();
    certified.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    if certified != registered {
        return Err(SiteRecoveryError::OtherMounts {
            certified: mounts(&accepted.participant.mounts),
            registered: mounts(registered),
        });
    }
    Ok(accepted.participant)
}

fn audit(action: &str, resource: &str) -> AuditEntry {
    AuditEntry::system(action, resource)
}

#[cfg(test)]
mod tests;
