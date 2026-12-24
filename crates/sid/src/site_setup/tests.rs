// SPDX-License-Identifier: AGPL-3.0-only
//! Setup of a real empty store as a new site or as a recovered one, against
//! the certificates of the development platform of `sid_fed::test_support`.

use std::time::Duration;

use sid_core::models::{SITE_ADMISSION_PUBLICATION_KIND, WorkKind};
use sid_fed::participant::key_of_record;
use sid_fed::recipient::{ClassicalVerdict, Recipient};
use sid_fed::test_support::{
    ORGANIZATIONS, OTHER_SITE_KEY, PARTICIPANT_SERIAL, SITE_KEY, enroll, hold_platform,
    site_public_key,
};
use uuid::Uuid;

use super::*;
use crate::test_support::{keys, storage};

/// The address the participant fixtures are entered at.
const ROOT: &str = "https://b.sid.example.com";

fn site_id() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0c0c)
}

/// An empty store, its keys and the platform's verifier.
struct Empty {
    storage: Arc<dyn StorageBackend>,
    keys: Arc<dyn KeyManager>,
    recipient: Arc<Recipient>,
}

async fn empty() -> Empty {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let recipient = Arc::new(Recipient::new(storage.clone(), ClassicalVerdict));
    hold_platform(recipient.as_ref(), 1, &[]).await;
    Empty {
        storage,
        keys: keys(),
        recipient,
    }
}

impl Empty {
    /// The store with the site key of `seed` already prepared, as a first
    /// recovery attempt leaves it.
    async fn prepared(self, seed: u8) -> Self {
        sid_authn::instance_secret::load_or_create(
            self.storage.as_ref(),
            self.keys.as_ref(),
            InstanceSecret::FederationSiteKey,
            || Ok::<_, std::convert::Infallible>(sid_fed::test_support::site_key(seed)),
        )
        .await
        .unwrap();
        self
    }

    async fn recover(
        &self,
        root: &str,
        certificate: Option<Vec<u8>>,
    ) -> Result<Organization, SiteSetupError> {
        self.recover_selected(root, selected(), certificate).await
    }

    async fn recover_selected(
        &self,
        root: &str,
        selected: CertifiedSite,
        certificate: Option<Vec<u8>>,
    ) -> Result<Organization, SiteSetupError> {
        self.recover_with(root, selected, certificate, None).await
    }

    async fn recover_with(
        &self,
        root: &str,
        selected: CertifiedSite,
        certificate: Option<Vec<u8>>,
        admissions: Option<RecordedAdmissions>,
    ) -> Result<Organization, SiteSetupError> {
        self.recover_at(root, &[ROOT], selected, certificate, admissions)
            .await
    }

    async fn recover_at(
        &self,
        root: &str,
        registered: &[&str],
        selected: CertifiedSite,
        certificate: Option<Vec<u8>>,
        admissions: Option<RecordedAdmissions>,
    ) -> Result<Organization, SiteSetupError> {
        let root = Url::parse(root).unwrap();
        let served = [base_issuer_entry(&root).unwrap()];
        self.recover_serving(
            &root,
            &served,
            registered,
            selected,
            certificate,
            admissions,
        )
        .await
    }

    /// Recovery on a host whose trusted configuration binds `served`.
    async fn recover_serving(
        &self,
        root: &Url,
        served: &[Mount],
        registered: &[&str],
        selected: CertifiedSite,
        certificate: Option<Vec<u8>>,
        admissions: Option<RecordedAdmissions>,
    ) -> Result<Organization, SiteSetupError> {
        let site = SetupSite::Registered {
            site: selected.site,
            admissions,
        };
        self.set_up(
            root,
            served,
            registered,
            selected.organization,
            site,
            certificate,
        )
        .await
    }

    /// Setup as a new site of `organization`, entered at [`ROOT`].
    async fn add(
        &self,
        organization: OrgId,
        certificate: Option<Vec<u8>>,
    ) -> Result<Organization, SiteSetupError> {
        let root = Url::parse(ROOT).unwrap();
        let served = [base_issuer_entry(&root).unwrap()];
        self.set_up(
            &root,
            &served,
            &[ROOT],
            organization,
            SetupSite::New,
            certificate,
        )
        .await
    }

    async fn set_up(
        &self,
        root: &Url,
        served: &[Mount],
        entries: &[&str],
        organization: OrgId,
        site: SetupSite,
        certificate: Option<Vec<u8>>,
    ) -> Result<Organization, SiteSetupError> {
        set_up(
            self.storage.as_ref(),
            self.keys.as_ref(),
            root,
            served,
            &SiteSetup {
                participants: self.recipient.clone(),
                organization,
                site,
                mounts: entries
                    .iter()
                    .map(|entry| Mount::parse(entry).unwrap())
                    .collect(),
                certificate: certificate.map(|certificate| SiteCertificate {
                    certificate,
                    chain: vec![],
                }),
            },
        )
        .await
    }

    async fn settings(&self) -> Option<LoginSettings> {
        self.storage.login_settings().await.unwrap()
    }

    async fn nothing_owned(&self) {
        assert_eq!(self.storage.instance_organization().await.unwrap(), None);
    }

    async fn publications_owed(&self) -> usize {
        self.storage
            .claim_work(
                &[WorkKind::new(SITE_ADMISSION_PUBLICATION_KIND).unwrap()],
                "test",
                100,
                Duration::from_secs(60),
            )
            .await
            .unwrap()
            .len()
    }
}

/// The fixture site, as the manager selects it.
fn selected() -> CertifiedSite {
    CertifiedSite {
        organization: OrgId::from_uuid(ORGANIZATIONS[1]).unwrap(),
        site: site_id(),
    }
}

/// The platform's certificate of the fixture site for the key of `seed`.
fn certificate(seed: u8) -> Vec<u8> {
    enroll(ORGANIZATIONS[1], site_id(), &site_public_key(seed), &[ROOT])
}

// Without a certificate an empty store prepares one site key and shows the
// record publishing exactly that key and the address to be recovered; a
// second open shows the same key. Nothing is owned meanwhile. Bug
// prevented: a recovery that draws a new key on every start, so the
// certificate the manager obtained never matches, or an empty store that
// allocates a new organization before the site is recovered.
#[tokio::test]
async fn a_recovery_without_a_certificate_shows_one_pending_key() {
    let e = empty().await;
    let Err(SiteSetupError::Pending(first)) = e.recover(ROOT, None).await else {
        panic!("pending");
    };
    assert_eq!(
        key_of_record(&first.key_record).as_deref(),
        Some(first.public_key.as_slice())
    );
    assert_eq!(first.mounts, [Mount::parse(ROOT).unwrap()]);
    let Err(SiteSetupError::Pending(again)) = e.recover(ROOT, None).await else {
        panic!("pending");
    };
    assert_eq!(again, first);
    e.nothing_owned().await;
}

// The certificate for the prepared key, the served address and the
// registered organization makes that organization the installation's own
// and holds the certificate, owing no publication: the site states whom it
// admits only after its administrator confirmed the settings. Opening again
// keeps it. Bug prevented: a recovered installation under a new
// organization identifier, or one publishing its startup defaults over the
// site's surviving admission.
#[tokio::test]
async fn the_certified_site_becomes_the_installations_own() {
    let e = empty().await.prepared(SITE_KEY).await;
    let organization = e.recover(ROOT, Some(certificate(SITE_KEY))).await.unwrap();
    assert_eq!(organization.id.into_uuid(), ORGANIZATIONS[1]);
    assert_eq!(
        e.storage
            .site_enrollment()
            .await
            .unwrap()
            .unwrap()
            .certificate,
        certificate(SITE_KEY)
    );
    assert_eq!(e.publications_owed().await, 0);
    assert_eq!(e.recover(ROOT, None).await.unwrap(), organization);
}

// An interruption after the certificate was held and before the
// organization was stored resumes from the held certificate on the next
// open, and the store is never provisioned as a new organization meanwhile.
// Bug prevented: a crash between the two writes leaving an installation
// that starts as a fresh organization beside its own site certificate.
#[tokio::test]
async fn an_interrupted_recovery_resumes_from_the_held_certificate() {
    let e = empty().await.prepared(SITE_KEY).await;
    assert!(
        e.storage
            .set_site_enrollment(
                &SiteEnrollment {
                    certificate: certificate(SITE_KEY),
                    chain: vec![],
                },
                None,
                AuditEntry::system("test", "site_enrollment").into(),
            )
            .await
            .unwrap()
    );
    assert!(unfinished(e.storage.as_ref()).await.unwrap());
    let organization = e.recover(ROOT, None).await.unwrap();
    assert_eq!(organization.id.into_uuid(), ORGANIZATIONS[1]);
    assert!(!unfinished(e.storage.as_ref()).await.unwrap());
}

// A certificate for another key, another address or one the platform
// revoked leaves the store in recovery, owning nothing and holding no
// certificate. Bug prevented: an installation adopting an organization
// through a certificate it holds no key for, one entered elsewhere, or the
// replaced certificate of the lost installation.
#[tokio::test]
async fn a_mismatched_or_revoked_certificate_recovers_nothing() {
    let e = empty().await.prepared(OTHER_SITE_KEY).await;
    assert!(matches!(
        e.recover(ROOT, Some(certificate(SITE_KEY))).await,
        Err(SiteSetupError::AnotherKey)
    ));
    e.nothing_owned().await;

    let e = empty().await.prepared(SITE_KEY).await;
    const ELSEWHERE: &str = "https://c.sid.example.com";
    assert!(matches!(
        e.recover_at(
            ELSEWHERE,
            &[ELSEWHERE],
            selected(),
            Some(certificate(SITE_KEY)),
            None
        )
        .await,
        Err(SiteSetupError::OtherMounts { .. })
    ));
    e.nothing_owned().await;

    hold_platform(e.recipient.as_ref(), 2, &[PARTICIPANT_SERIAL]).await;
    assert!(matches!(
        e.recover(ROOT, Some(certificate(SITE_KEY))).await,
        Err(SiteSetupError::Refused(_))
    ));
    e.nothing_owned().await;
    assert_eq!(e.storage.site_enrollment().await.unwrap(), None);
}

// A current certificate for the prepared key and address, but of another
// site or organization than the one selected in setup, recovers nothing
// and holds nothing. Bug prevented: an installation taking ownership from
// whichever certificate it is handed instead of the site its manager chose.
#[tokio::test]
async fn a_certificate_of_another_site_than_selected_recovers_nothing() {
    let e = empty().await.prepared(SITE_KEY).await;
    let another_site = CertifiedSite {
        site: Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0d0d),
        ..selected()
    };
    let refused = e
        .recover_selected(ROOT, another_site, Some(certificate(SITE_KEY)))
        .await;
    assert!(
        matches!(refused, Err(SiteSetupError::NotTheSelectedSite { .. })),
        "{refused:?}"
    );
    e.nothing_owned().await;
    assert_eq!(e.storage.site_enrollment().await.unwrap(), None);

    let another_organization = CertifiedSite {
        organization: OrgId::from_uuid(ORGANIZATIONS[2]).unwrap(),
        ..selected()
    };
    let refused = e
        .recover_selected(ROOT, another_organization, Some(certificate(SITE_KEY)))
        .await;
    assert!(
        matches!(
            refused,
            Err(SiteSetupError::NotTheSelectedOrganization { .. })
        ),
        "{refused:?}"
    );
    e.nothing_owned().await;
    assert_eq!(e.storage.site_enrollment().await.unwrap(), None);
}

// An empty installation set up as a new site waits with one key while no
// certificate is given, then takes the chosen organization with the
// certificate of the site the platform assigned. Its settings wait for no
// comparison and its first statements are owed, once: opening again changes
// nothing. Bug prevented: a further installation starting under another
// organization identifier, one asking its operator for a site identifier
// only the platform can assign, or one the platform never hears from.
#[tokio::test]
async fn a_new_site_takes_the_chosen_organization_and_its_assigned_site() {
    let organization = selected().organization;
    let e = empty().await;
    let Err(SiteSetupError::Pending(first)) = e.add(organization, None).await else {
        panic!("pending");
    };
    let Err(SiteSetupError::Pending(again)) = e.add(organization, None).await else {
        panic!("pending");
    };
    assert_eq!(
        again.public_key, first.public_key,
        "a restart shows the same key"
    );
    e.nothing_owned().await;

    let e = empty().await.prepared(SITE_KEY).await;
    let own = e
        .add(organization, Some(certificate(SITE_KEY)))
        .await
        .unwrap();
    assert_eq!(own.id, organization);
    let held = e.storage.site_enrollment().await.unwrap().unwrap();
    assert_eq!(held.certificate, certificate(SITE_KEY));
    assert!(e.settings().await.is_none(), "nothing to compare with");
    let opened = e
        .add(organization, Some(certificate(SITE_KEY)))
        .await
        .unwrap();
    assert_eq!(opened, own);
    assert_eq!(e.publications_owed().await, 1);
}

// A certificate of another organization, for another key, for other
// addresses, or one the platform revoked sets up nothing: no organization,
// no certificate, no publication. Bug prevented: a new site, whose
// identifier is not known beforehand, taking its organization from whichever
// certificate it is given.
#[tokio::test]
async fn a_new_site_refuses_a_certificate_that_is_not_its_own() {
    let e = empty().await.prepared(SITE_KEY).await;
    let organization = selected().organization;
    let another = OrgId::from_uuid(ORGANIZATIONS[2]).unwrap();
    let refused = e.add(another, Some(certificate(SITE_KEY))).await;
    assert!(
        matches!(
            refused,
            Err(SiteSetupError::NotTheSelectedOrganization { .. })
        ),
        "{refused:?}"
    );
    let refused = e.add(organization, Some(certificate(OTHER_SITE_KEY))).await;
    assert!(
        matches!(refused, Err(SiteSetupError::AnotherKey)),
        "{refused:?}"
    );
    const ELSEWHERE: &str = "https://c.sid.example.com";
    let elsewhere = Url::parse(ELSEWHERE).unwrap();
    let refused = e
        .set_up(
            &elsewhere,
            &[base_issuer_entry(&elsewhere).unwrap()],
            &[ELSEWHERE],
            organization,
            SetupSite::New,
            Some(certificate(SITE_KEY)),
        )
        .await;
    assert!(
        matches!(refused, Err(SiteSetupError::OtherMounts { .. })),
        "{refused:?}"
    );
    hold_platform(e.recipient.as_ref(), 2, &[PARTICIPANT_SERIAL]).await;
    let refused = e.add(organization, Some(certificate(SITE_KEY))).await;
    assert!(
        matches!(refused, Err(SiteSetupError::Refused(_))),
        "{refused:?}"
    );
    e.nothing_owned().await;
    assert_eq!(e.storage.site_enrollment().await.unwrap(), None);
    assert_eq!(e.publications_owed().await, 0);
}

// A new site interrupted after its certificate was held and before the
// organization was stored resumes from that certificate, without being given
// it again, and is not provisioned as another organization meanwhile. Bug
// prevented: a crash between the two writes that needs a second enrollment,
// leaving the platform with a site nobody runs.
#[tokio::test]
async fn an_interrupted_new_site_resumes_from_the_held_certificate() {
    let e = empty().await.prepared(SITE_KEY).await;
    let held = SiteEnrollment {
        certificate: certificate(SITE_KEY),
        chain: vec![],
    };
    assert!(
        e.storage
            .set_site_enrollment(
                &held,
                None,
                AuditEntry::system("test", "site_enrollment").into(),
            )
            .await
            .unwrap()
    );
    assert!(unfinished(e.storage.as_ref()).await.unwrap());
    let own = e.add(selected().organization, None).await.unwrap();
    assert_eq!(own.id, selected().organization);
    assert!(!unfinished(e.storage.as_ref()).await.unwrap());
}

/// The lost installation's statement of `revision` at `mount`, signed with
/// the key of `seed` under its certificate then: what the platform recorded.
fn recorded_statement(seed: u8, mount: &str, revision: u64) -> Vec<u8> {
    sid_fed::test_support::site_statement(seed, ORGANIZATIONS[1], site_id(), mount, revision)
}

fn record(entries: Vec<RecordedEntry>) -> RecordedAdmissions {
    RecordedAdmissions {
        organization: selected().organization,
        site: site_id(),
        entries,
    }
}

// A recovered site's settings admit nobody and wait for the administrator's
// comparison with the platform's record. The record brought in setup is
// read from the lost installation's statements, signed with the lost key,
// and kept with the settings; without it the settings wait for the record.
// Bug prevented: a recovered site opening entry on its startup defaults, or
// taking a record it did not verify as the platform's statement of it.
#[tokio::test]
async fn a_recovered_site_waits_for_comparison_with_the_platforms_record() {
    let e = empty().await.prepared(SITE_KEY).await;
    e.recover(ROOT, Some(certificate(SITE_KEY))).await.unwrap();
    let waiting = e.settings().await.unwrap();
    assert_eq!(
        waiting.pending_comparison,
        Some(PendingComparison {
            reason: ComparisonReason::Recovered,
            platform: None,
        })
    );
    assert!(!waiting.admits_federated_sign_in());

    let e = empty().await.prepared(SITE_KEY).await;
    let mount = Mount::parse(ROOT).unwrap();
    e.recover_with(
        ROOT,
        selected(),
        Some(certificate(SITE_KEY)),
        Some(record(vec![RecordedEntry {
            mount: mount.to_string(),
            statement: Some(recorded_statement(OTHER_SITE_KEY, ROOT, 2)),
        }])),
    )
    .await
    .unwrap();
    let waiting = e.settings().await.unwrap();
    let platform = waiting
        .pending_comparison
        .as_ref()
        .and_then(|pending| pending.platform.clone())
        .expect("the record");
    assert_eq!(
        platform,
        PlatformAdmissions::new(
            &certificate(SITE_KEY),
            vec![EntryAdmission {
                mount: mount.to_string(),
                accepted: Some(AcceptedAdmission {
                    revision: 2,
                    allow_personal_profiles: true,
                    allow_foreign_corporate_profiles: false,
                    admitted_sources: Default::default(),
                }),
            }]
        )
        .unwrap()
    );
    assert!(!waiting.admits_federated_sign_in());
}

// A record of another site, naming other entries than the certificate
// lists, or carrying a statement that is not the site's own, recovers
// nothing: no organization, no certificate, no settings. Bug prevented: an
// incomplete or failed read taken as the platform holding nothing, or a
// forged statement setting the revision the site restates.
#[tokio::test]
async fn a_record_that_is_not_the_selected_sites_recovers_nothing() {
    let mount = Mount::parse(ROOT).unwrap().to_string();
    let cases = [
        (
            RecordedAdmissions {
                site: Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0d0d),
                ..record(vec![])
            },
            "another site",
        ),
        (record(vec![]), "no entry"),
        (
            record(vec![RecordedEntry {
                mount: "https://c.sid.example.com/".into(),
                statement: None,
            }]),
            "another entry",
        ),
        (
            record(vec![RecordedEntry {
                mount: mount.clone(),
                statement: Some(recorded_statement(OTHER_SITE_KEY, ROOT, 2)[1..].to_vec()),
            }]),
            "a broken statement",
        ),
    ];
    for (recorded, case) in cases {
        let e = empty().await.prepared(SITE_KEY).await;
        let refused = e
            .recover_with(
                ROOT,
                selected(),
                Some(certificate(SITE_KEY)),
                Some(recorded),
            )
            .await;
        assert!(
            matches!(refused, Err(SiteSetupError::Record(_))),
            "{case}: {refused:?}"
        );
        e.nothing_owned().await;
        assert_eq!(e.storage.site_enrollment().await.unwrap(), None, "{case}");
        assert_eq!(e.settings().await, None, "{case}");
    }
}

// The selected site's registered entries come from setup, and each must be
// one this host serves: an entry it is not configured for leaves recovery
// unfinished, naming it, with nothing prepared or owned; a set named
// without entries or with one twice is refused; and the pending request
// names the registered set. Bug prevented: a site recovered without the
// entries its registration lists, or entries taken as served because the
// registration or a certificate names them.
#[tokio::test]
async fn the_registered_entries_must_be_served_here() {
    let e = empty().await;
    let unserved = e
        .recover_at(
            ROOT,
            &[ROOT, "https://b.sid.example.com/work"],
            selected(),
            None,
            None,
        )
        .await;
    assert!(
        matches!(&unserved, Err(SiteSetupError::NotServed { unserved, .. })
            if unserved.contains("/work")),
        "{unserved:?}"
    );
    for named in [&[][..], &[ROOT, ROOT][..]] {
        assert!(matches!(
            e.recover_at(ROOT, named, selected(), None, None).await,
            Err(SiteSetupError::NoEntries)
        ));
    }
    e.nothing_owned().await;
    let Err(SiteSetupError::Pending(request)) =
        e.recover_at(ROOT, &[ROOT], selected(), None, None).await
    else {
        panic!("pending");
    };
    assert_eq!(request.mounts, [Mount::parse(ROOT).unwrap()]);
}

// A site registered at two entries recovers on a host whose trusted
// configuration binds both: the pending request names both, a certificate
// listing only one of them recovers nothing, and the full set recovers the
// site. Bug prevented: a multi-entry site recovered at its root alone, or
// refused although its host serves every entry.
#[tokio::test]
async fn a_site_with_two_served_entries_recovers_both() {
    // The second entry as a host binding a scoped issuer of its own
    // organization would serve it, under the same root.
    const SECOND: &str = "https://b.sid.example.com/i/0123456789abcdef0123456789abcdef";
    let root = Url::parse(ROOT).unwrap();
    let served = [Mount::parse(ROOT).unwrap(), Mount::parse(SECOND).unwrap()];
    let e = empty().await;
    let Err(SiteSetupError::Pending(request)) = e
        .recover_serving(&root, &served, &[SECOND, ROOT], selected(), None, None)
        .await
    else {
        panic!("pending");
    };
    let mut expected = served.to_vec();
    expected.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    assert_eq!(request.mounts, expected);

    let e = empty().await.prepared(SITE_KEY).await;
    let root_only = enroll(
        ORGANIZATIONS[1],
        site_id(),
        &site_public_key(SITE_KEY),
        &[ROOT],
    );
    assert!(matches!(
        e.recover_serving(
            &root,
            &served,
            &[ROOT, SECOND],
            selected(),
            Some(root_only),
            None
        )
        .await,
        Err(SiteSetupError::OtherMounts { .. })
    ));
    e.nothing_owned().await;

    let both = enroll(
        ORGANIZATIONS[1],
        site_id(),
        &site_public_key(SITE_KEY),
        &[ROOT, SECOND],
    );
    let organization = e
        .recover_serving(
            &root,
            &served,
            &[ROOT, SECOND],
            selected(),
            Some(both),
            None,
        )
        .await
        .unwrap();
    assert_eq!(organization.id, selected().organization);
}

// After a certificate was replaced and before the record checked against
// the replaced one was dropped, a restart shows no record and cannot
// confirm one; the same certificate held again with no new file keeps the
// record it was checked against. Bug prevented: an administrator shown, or
// confirming, a record of a replaced certificate as the one in force.
#[tokio::test]
async fn a_record_of_a_replaced_certificate_is_no_record() {
    use crate::login_settings::LoginSettingsAdmin;
    use sid_proto::sid::v1::admin::UpdateLoginSettingsRequest;
    let e = empty().await.prepared(SITE_KEY).await;
    e.recover_with(
        ROOT,
        selected(),
        Some(certificate(SITE_KEY)),
        Some(recorded_at(2)),
    )
    .await
    .unwrap();
    let admin = crate::test_support::administrator(
        crate::test_support::stored_profile(e.storage.as_ref(), "admin").await,
    );
    let settings = LoginSettingsAdmin::new(e.storage.clone());
    let read = settings.settings(&admin).await.unwrap();
    assert_eq!(read.comparison.unwrap().entries.len(), 1, "the record");

    // As an interruption between replacing the certificate and dropping
    // the record leaves it.
    let held = e.storage.site_enrollment().await.unwrap().unwrap();
    let replaced = SiteEnrollment {
        certificate: vec![0x30, 0x00],
        chain: vec![],
    };
    assert!(
        e.storage
            .set_site_enrollment(
                &replaced,
                Some(&held),
                AuditEntry::system("test", "replaced").into()
            )
            .await
            .unwrap()
    );
    assert!(kept_revision(&e).await.is_some(), "still stored");
    let read = settings.settings(&admin).await.unwrap();
    assert!(read.comparison.unwrap().entries.is_empty(), "shown as none");
    let confirm = settings
        .update(
            &admin,
            crate::test_support::operation(e.storage.as_ref(), "confirm").await,
            UpdateLoginSettingsRequest {
                confirm_comparison: true,
                expected_revision: read.revision,
                ..Default::default()
            },
        )
        .await;
    assert!(
        matches!(
            confirm,
            Err(crate::login_settings::LoginSettingsError::ComparisonMissing)
        ),
        "{confirm:?}"
    );

    // The same certificate held again: its record stands.
    assert!(
        e.storage
            .set_site_enrollment(
                &held,
                Some(&replaced),
                AuditEntry::system("test", "again").into()
            )
            .await
            .unwrap()
    );
    let read = settings.settings(&admin).await.unwrap();
    assert_eq!(read.comparison.unwrap().entries.len(), 1);
}

/// The record of the fixture site's only entry stating `revision`.
fn recorded_at(revision: u64) -> RecordedAdmissions {
    record(vec![RecordedEntry {
        mount: Mount::parse(ROOT).unwrap().to_string(),
        statement: Some(recorded_statement(OTHER_SITE_KEY, ROOT, revision)),
    }])
}

/// The revision the waiting settings' record states for the only entry.
async fn kept_revision(e: &Empty) -> Option<u64> {
    let platform = e.settings().await?.pending_comparison?.platform?;
    platform
        .entries()
        .first()?
        .accepted
        .as_ref()
        .map(|a| a.revision)
}

// A recovery interrupted after its certificate was held, with the record
// the manager read then, is resumed: the record read again and brought now
// replaces the kept one, and a resume that brings none keeps the record
// already checked for that certificate. Bug prevented: an administrator
// comparing with a stale revision after the newer record was accepted, or
// a resume without the file losing the verified record.
#[tokio::test]
async fn a_resumed_recovery_keeps_the_record_brought_last() {
    let e = empty().await.prepared(SITE_KEY).await;
    let interrupted = e
        .recover_with(
            ROOT,
            selected(),
            Some(certificate(SITE_KEY)),
            Some(recorded_at(2)),
        )
        .await;
    assert!(interrupted.is_ok(), "{interrupted:?}");
    assert_eq!(kept_revision(&e).await, Some(2));
    // As an interruption before the organization is stored leaves it.
    let e = empty().await.prepared(SITE_KEY).await;
    assert!(
        e.storage
            .set_site_enrollment(
                &SiteEnrollment {
                    certificate: certificate(SITE_KEY),
                    chain: vec![],
                },
                None,
                AuditEntry::system("test", "site_enrollment").into(),
            )
            .await
            .unwrap()
    );
    let platform = platform_record(
        e.recipient.as_ref(),
        selected(),
        &certificate(SITE_KEY),
        &[Mount::parse(ROOT).unwrap()],
        &recorded_at(2),
    )
    .await
    .unwrap();
    assert!(
        e.storage
            .set_login_settings(
                &LoginSettings {
                    pending_comparison: Some(PendingComparison {
                        reason: ComparisonReason::Recovered,
                        platform: Some(platform),
                    }),
                    ..LoginSettings::default()
                },
                None,
                AuditEntry::system("test", "login_settings").into(),
            )
            .await
            .unwrap()
    );
    let resumed = e
        .recover_with(ROOT, selected(), None, Some(recorded_at(3)))
        .await;
    assert!(resumed.is_ok(), "{resumed:?}");
    assert_eq!(kept_revision(&e).await, Some(3), "the record brought now");

    let e2 = empty().await.prepared(SITE_KEY).await;
    assert!(
        e2.storage
            .set_site_enrollment(
                &SiteEnrollment {
                    certificate: certificate(SITE_KEY),
                    chain: vec![],
                },
                None,
                AuditEntry::system("test", "site_enrollment").into(),
            )
            .await
            .unwrap()
    );
    assert!(
        e2.storage
            .set_login_settings(
                &e.settings().await.unwrap(),
                None,
                AuditEntry::system("test", "login_settings").into(),
            )
            .await
            .unwrap()
    );
    e2.recover(ROOT, None).await.unwrap();
    assert_eq!(kept_revision(&e2).await, Some(3), "kept without a new file");
}

// A recovery finished without the platform's record, opened again with the
// record in setup, keeps that record with the waiting settings: the setup
// path completes the comparison after the organization is stored. A record
// of another site stops the start; once nothing waits, a record left in
// setup is not used. Bug prevented: a record brought on a later start
// silently ignored, so the settings could only be confirmed through the RPC.
#[tokio::test]
async fn a_record_brought_after_recovery_is_kept() {
    let e = empty().await.prepared(SITE_KEY).await;
    e.recover(ROOT, Some(certificate(SITE_KEY))).await.unwrap();
    assert_eq!(kept_revision(&e).await, None);

    let other = RecordedAdmissions {
        site: Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0d0d),
        ..recorded_at(2)
    };
    let refused = e.recover_with(ROOT, selected(), None, Some(other)).await;
    assert!(
        matches!(
            refused,
            Err(SiteSetupError::Record(RecordError::AnotherSite))
        ),
        "{refused:?}"
    );
    assert_eq!(kept_revision(&e).await, None);

    let opened = e
        .recover_with(ROOT, selected(), None, Some(recorded_at(2)))
        .await;
    assert!(opened.is_ok(), "{opened:?}");
    assert_eq!(kept_revision(&e).await, Some(2), "the record brought now");

    // A selection of another site of the same organization at the same
    // address, with that site's record: the held certificate is not of it,
    // and the record kept stays.
    let another = Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0e0e);
    let refused = e
        .recover_with(
            ROOT,
            CertifiedSite {
                organization: selected().organization,
                site: another,
            },
            None,
            Some(RecordedAdmissions {
                organization: selected().organization,
                site: another,
                entries: vec![RecordedEntry {
                    mount: Mount::parse(ROOT).unwrap().to_string(),
                    // That site's record of no statement for the entry: no
                    // signature decides, only whose site it is.
                    statement: None,
                }],
            }),
        )
        .await;
    assert!(
        matches!(refused, Err(SiteSetupError::NotTheSelectedSite { .. })),
        "{refused:?}"
    );
    assert_eq!(kept_revision(&e).await, Some(2), "the record kept stays");

    // Confirmed meanwhile: nothing waits, and the record left in setup is
    // not used.
    let confirmed = LoginSettings {
        pending_comparison: None,
        ..e.settings().await.unwrap()
    };
    assert!(
        e.storage
            .set_login_settings(
                &confirmed,
                e.settings().await.as_ref(),
                AuditEntry::system("test", "login_settings").into(),
            )
            .await
            .unwrap()
    );
    let again = e
        .recover_with(ROOT, selected(), None, Some(recorded_at(3)))
        .await;
    assert!(again.is_ok(), "{again:?}");
    assert_eq!(e.settings().await.unwrap().pending_comparison, None);
}

// A store that already holds an organization keeps it whatever certificate
// a recovery brings. Bug prevented: an initialized installation whose owner
// is changed in place by a recovery started on the wrong store.
#[tokio::test]
async fn an_initialized_store_keeps_its_organization() {
    let e = empty().await.prepared(SITE_KEY).await;
    let own = sid_authn::instance_org::ensure(e.storage.as_ref(), "b.sid.example.com")
        .await
        .unwrap();
    let opened = e.recover(ROOT, Some(certificate(SITE_KEY))).await.unwrap();
    assert_eq!(opened, own);
    let opened = e
        .add(selected().organization, Some(certificate(SITE_KEY)))
        .await
        .unwrap();
    assert_eq!(opened, own);
    assert_eq!(e.storage.site_enrollment().await.unwrap(), None);
}
