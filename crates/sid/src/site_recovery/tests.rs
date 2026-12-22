// SPDX-License-Identifier: AGPL-3.0-only
//! Recovery of a registered site on a real empty store, against the
//! certificates of the development platform of `sid_fed::test_support`.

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
    ) -> Result<Organization, SiteRecoveryError> {
        self.recover_selected(root, selected(), certificate).await
    }

    async fn recover_selected(
        &self,
        root: &str,
        selected: SelectedSite,
        certificate: Option<Vec<u8>>,
    ) -> Result<Organization, SiteRecoveryError> {
        recover(
            self.storage.as_ref(),
            self.keys.as_ref(),
            &Url::parse(root).unwrap(),
            &SiteRecovery {
                participants: self.recipient.clone(),
                selected,
                certificate: certificate.map(|certificate| SiteCertificate {
                    certificate,
                    chain: vec![],
                }),
            },
        )
        .await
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
fn selected() -> SelectedSite {
    SelectedSite {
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
    let Err(SiteRecoveryError::Pending(first)) = e.recover(ROOT, None).await else {
        panic!("pending");
    };
    assert_eq!(
        key_of_record(&first.key_record).as_deref(),
        Some(first.public_key.as_slice())
    );
    assert_eq!(first.mounts, [Mount::parse(ROOT).unwrap()]);
    let Err(SiteRecoveryError::Pending(again)) = e.recover(ROOT, None).await else {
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
        Err(SiteRecoveryError::AnotherKey)
    ));
    e.nothing_owned().await;

    let e = empty().await.prepared(SITE_KEY).await;
    assert!(matches!(
        e.recover("https://c.sid.example.com", Some(certificate(SITE_KEY)))
            .await,
        Err(SiteRecoveryError::OtherMounts { .. })
    ));
    e.nothing_owned().await;

    hold_platform(e.recipient.as_ref(), 2, &[PARTICIPANT_SERIAL]).await;
    assert!(matches!(
        e.recover(ROOT, Some(certificate(SITE_KEY))).await,
        Err(SiteRecoveryError::Refused(_))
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
    for other in [
        SelectedSite {
            site: Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0d0d),
            ..selected()
        },
        SelectedSite {
            organization: OrgId::from_uuid(ORGANIZATIONS[2]).unwrap(),
            ..selected()
        },
    ] {
        assert!(matches!(
            e.recover_selected(ROOT, other, Some(certificate(SITE_KEY)))
                .await,
            Err(SiteRecoveryError::NotTheSelectedSite { .. })
        ));
        e.nothing_owned().await;
        assert_eq!(e.storage.site_enrollment().await.unwrap(), None);
    }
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
    assert_eq!(e.storage.site_enrollment().await.unwrap(), None);
}
