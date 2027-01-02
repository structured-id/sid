// SPDX-License-Identifier: AGPL-3.0-only
//! Invitations for usernames and addresses of another domain: handed to the
//! one site that serves the domain, which its own certificate and receipt
//! prove, or, for an address whose domain publishes none, to the platform.

use std::collections::VecDeque;
use std::time::{Duration, SystemTime};

use sid_core::models::{InviteReceiver, PresentedInvite};
use sid_fed::invitation_notice::{RECEIPT, Receipt, statement_digest};
use sid_fed::participant::Mount;
use sid_fed::site_key::SiteKey;
use sid_fed::site_statement::{StatedBy, sealed};
use sid_fed::test_support::{OTHER_SITE_KEY, SITE_KEY, enroll, site_key, site_public_key};
use sid_plugin::federated_sites::{
    AnsweredSite, DomainSite, FederatedSites, SiteLookupError, Unpublished,
};
use sid_plugin::invitation_notice::NoticeError;
use sid_proto::sid::v1::admin::invite_destination::To;
use uuid::Uuid;

use super::platform::{Noticing, noticing_through};
use super::*;

/// The entry of the receiving sites, on a host apart from the domain's.
const MOUNT: &str = "https://b.sid.example.com";
const DOMAIN: &str = "acme.example";

fn id(last: u128) -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0000 + last)
}

/// The site serving the domain, and another one of the same organization.
fn serving() -> InviteReceiver {
    InviteReceiver::Site {
        organization: id(0x0b0b),
        site: id(0x0c0c),
    }
}

fn sibling() -> InviteReceiver {
    InviteReceiver::Site {
        organization: id(0x0b0b),
        site: id(1),
    }
}

/// The key each of the two is enrolled with.
fn seed(site: InviteReceiver) -> u8 {
    if site == serving() {
        OTHER_SITE_KEY
    } else {
        SITE_KEY
    }
}

fn certificate(site: InviteReceiver) -> Vec<u8> {
    let key = site_public_key(seed(site));
    let (organization, site) = site.columns();
    enroll(organization, site, &key, &[MOUNT])
}

fn answered(site: InviteReceiver) -> DomainSite {
    DomainSite::Answered(AnsweredSite {
        mount: MOUNT.into(),
        certificate: certificate(site),
        chain: vec![],
    })
}

/// The federation: what the domain names, who signs receipts, and what was
/// asked and handed over.
struct Sites {
    domain: Mutex<Result<DomainSite, SiteLookupError>>,
    signer: Mutex<InviteReceiver>,
    failures: Mutex<VecDeque<NoticeError>>,
    asked: Mutex<Vec<(String, Unpublished)>>,
    handed: Mutex<Vec<(String, Vec<u8>)>>,
}

impl Sites {
    fn serving() -> Arc<Self> {
        Arc::new(Self {
            domain: Mutex::new(Ok(answered(serving()))),
            signer: Mutex::new(serving()),
            failures: Mutex::default(),
            asked: Mutex::default(),
            handed: Mutex::default(),
        })
    }

    /// The domain names `site` from now on.
    fn moves_to(&self, site: InviteReceiver) {
        *self.domain.lock().unwrap() = Ok(answered(site));
        *self.signer.lock().unwrap() = site;
    }

    fn handed(&self) -> Vec<Vec<u8>> {
        let handed = self.handed.lock().unwrap();
        handed.iter().map(|(_, notice)| notice.clone()).collect()
    }
}

#[async_trait]
impl FederatedSites for Sites {
    async fn find(
        &self,
        domain: &str,
        unpublished: Unpublished,
    ) -> Result<DomainSite, SiteLookupError> {
        let asked = (domain.to_owned(), unpublished);
        self.asked.lock().unwrap().push(asked);
        self.domain.lock().unwrap().clone()
    }

    async fn notify(&self, mount: &str, notice: &[u8]) -> Result<Vec<u8>, NoticeError> {
        let handed = (mount.to_owned(), notice.to_vec());
        self.handed.lock().unwrap().push(handed);
        if let Some(failure) = self.failures.lock().unwrap().pop_front() {
            return Err(failure);
        }
        let site = *self.signer.lock().unwrap();
        let not_after = SystemTime::now() + Duration::from_secs(300);
        let not_after = not_after.duration_since(SystemTime::UNIX_EPOCH).unwrap();
        let receipt = Receipt {
            by: StatedBy {
                organization: site.columns().0,
                site: site.columns().1,
                mount: Mount::parse(MOUNT).unwrap(),
                not_after: not_after.as_secs().try_into().unwrap(),
                certificate: certificate(site),
                chain: vec![],
            },
            notice: statement_digest(notice),
        };
        let key = SiteKey::read(&site_key(seed(site))).unwrap();
        Ok(sealed(RECEIPT, &receipt.payload(), |input| {
            Ok::<_, std::convert::Infallible>(key.sign(input))
        })
        .unwrap())
    }
}

/// An invitation for `kim` of the domain, and the delivery owed for it.
async fn invited(sites: &Arc<Sites>) -> (Noticing, InviteId, ClaimedWork) {
    invited_as(sites, To::FederatedUsername("Kim#Acme.example".into())).await
}

/// An invitation for an address at the domain, and the delivery owed for it.
async fn mailed(sites: &Arc<Sites>) -> (Noticing, InviteId, ClaimedWork) {
    invited_as(sites, To::Email("Kim@Acme.example".into())).await
}

/// By a member of the federation that has no mail provider.
async fn invited_as(sites: &Arc<Sites>, to: To) -> (Noticing, InviteId, ClaimedWork) {
    let n = noticing_through(true, Some(sites.clone())).await;
    let key = "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d41";
    let created = n.invite_to(to, true, false, key).await.unwrap();
    assert!(!format!("{created:?}").to_lowercase().contains("acme"));
    let invite = created.id.unwrap().try_into().unwrap();
    let [work] = <[ClaimedWork; 1]>::try_from(n.delivering.owed_deliveries().await).unwrap();
    (n, invite, work)
}

async fn receiver(n: &Noticing, invite: InviteId) -> Option<InviteReceiver> {
    let stored = n.site.storage.get_invite(invite).await.unwrap();
    stored.unwrap().receiver
}

// A name of a domain is looked up by its domain alone and the notice goes to
// the exact entry the domain's site answers with, which is kept as the
// invite's receiver; neither the platform nor a local account spelled alike
// is told. Bug prevented: the invited name leaking to a name server, or an
// organization's user looked for at the platform.
#[tokio::test]
async fn a_name_of_a_domain_goes_to_the_site_serving_it() {
    let sites = Sites::serving();
    let (n, invite, work) = invited(&sites).await;
    let local = n.delivering.holder("kim").await;
    let outcome = n.delivering.handler.handle(&work).await;
    assert_eq!(outcome, WorkOutcome::Done(None));

    assert_eq!(
        *sites.asked.lock().unwrap(),
        [(DOMAIN.to_owned(), Unpublished::AskDomain)]
    );
    assert_eq!(sites.handed.lock().unwrap()[0].0, MOUNT);
    let [notice] = &n.read(sites.handed()).await[..] else {
        panic!("one notice is handed over");
    };
    // Signed for that entry alone: another site at its host cannot take it.
    assert_eq!(notice.receiver, Mount::parse(MOUNT));
    assert_eq!(notice.to, Invited::Username("kim#acme.example".into()));
    assert_eq!(notice.invitation, invite.into_uuid());
    assert_eq!(receiver(&n, invite).await, Some(serving()));
    assert!(n.taken().await.is_empty());
    assert!(n.delivering.listed(local).await.is_empty());
}

// Once a site may have taken the notice, only that site is ever told: the
// domain naming another one, even of the same organization, ends the
// delivery, and the same site is told again. Bug prevented: an answer lost on
// the way inviting two users at two installations.
#[tokio::test]
async fn a_repeat_never_goes_to_another_site() {
    for moved in [true, false] {
        let sites = Sites::serving();
        let (n, invite, work) = invited(&sites).await;
        let lost = NoticeError::Unavailable("the answer was lost".into());
        sites.failures.lock().unwrap().push_back(lost);
        let handler = &n.delivering.handler;
        let outcome = handler.handle(&work).await;
        assert!(matches!(outcome, WorkOutcome::Retry(_)), "{outcome:?}");
        if moved {
            sites.moves_to(sibling());
        }
        let outcome = handler.handle(&work).await;
        if moved {
            assert!(matches!(outcome, WorkOutcome::Permanent(_)), "{outcome:?}");
            assert_eq!(sites.handed().len(), 1);
        } else {
            assert_eq!(outcome, WorkOutcome::Done(None));
            assert_eq!(sites.handed().len(), 2);
        }
        assert_eq!(receiver(&n, invite).await, Some(serving()));
    }
}

// Nothing is handed over unless the domain's site is found and proven: an
// outage is tried again, a disabled service and a refusal are final, and an
// address the certificate does not list is nobody's. None of them falls back
// to the platform. Bug prevented: an outage read as a missing site, or a
// notice sent to whatever address an answer names.
#[tokio::test]
async fn only_a_proven_site_is_handed_the_notice() {
    let elsewhere = DomainSite::Answered(AnsweredSite {
        mount: "https://elsewhere.example.com".into(),
        certificate: certificate(serving()),
        chain: vec![],
    });
    for (domain, is_final) in [
        (Ok(DomainSite::Disabled), true),
        (Err(SiteLookupError::Refused("not served".into())), true),
        (Err(SiteLookupError::Unavailable("away".into())), false),
        (Ok(elsewhere), false),
    ] {
        let sites = Sites::serving();
        let (n, invite, work) = invited(&sites).await;
        *sites.domain.lock().unwrap() = domain.clone();
        let outcome = n.delivering.handler.handle(&work).await;
        match outcome {
            WorkOutcome::Permanent(_) if is_final => {}
            WorkOutcome::Retry(_) if !is_final => {}
            other => panic!("{domain:?}: {other:?}"),
        }
        assert!(sites.handed().is_empty(), "{domain:?}");
        assert!(n.taken().await.is_empty(), "{domain:?}");
        assert_eq!(receiver(&n, invite).await, None, "{domain:?}");
    }
}

// A receipt another site signed is not the receiver's word, though both
// belong to one organization and share an entry. Bug prevented: a delivery
// counted as done by a site that never took it.
#[tokio::test]
async fn a_receipt_of_another_site_is_refused() {
    let sites = Sites::serving();
    let (n, invite, work) = invited(&sites).await;
    *sites.signer.lock().unwrap() = sibling();
    let outcome = n.delivering.handler.handle(&work).await;
    assert!(matches!(outcome, WorkOutcome::Permanent(_)), "{outcome:?}");
    assert_eq!(receiver(&n, invite).await, Some(serving()));
}

// An address is handed to the site its domain publishes, and to the platform
// when the domain conclusively publishes none; the lookup learns the domain
// alone, whoever takes the notice is kept, and nothing is mailed from here.
// The invite stays its authority's to confirm: registering here with the
// address does not use it. Bug prevented: one invitation mailed by two
// installations, or an address at a domain without a site reaching nobody.
#[tokio::test]
async fn an_address_goes_to_its_domains_authority() {
    for (domain, keeps) in [
        (answered(serving()), serving()),
        (DomainSite::Unpublished, InviteReceiver::Platform),
    ] {
        let sites = Sites::serving();
        *sites.domain.lock().unwrap() = Ok(domain);
        let (n, invite, work) = mailed(&sites).await;
        let outcome = n.delivering.handler.handle(&work).await;
        assert_eq!(outcome, WorkOutcome::Done(None));
        assert_eq!(
            *sites.asked.lock().unwrap(),
            [(DOMAIN.to_owned(), Unpublished::Report)]
        );
        let (at_site, at_platform) = (n.read(sites.handed()).await, n.taken().await);
        let (told, silent) = match keeps {
            InviteReceiver::Platform => (at_platform, at_site),
            InviteReceiver::Site { .. } => (at_site, at_platform),
        };
        assert!(silent.is_empty());
        let [notice] = &told[..] else {
            panic!("one notice is handed over");
        };
        // The platform and a site can share one address: the notice says
        // which of them was chosen.
        let chosen = match keeps {
            InviteReceiver::Platform => None,
            InviteReceiver::Site { .. } => Mount::parse(MOUNT),
        };
        assert_eq!(notice.receiver, chosen);
        assert_eq!(notice.to, Invited::Email("Kim@acme.example".into()));
        assert_eq!(receiver(&n, invite).await, Some(keeps));
        assert!(n.delivering.sent().is_empty());
        let stored = n.site.storage.get_invite(invite).await.unwrap().unwrap();
        assert!(!stored.is_used_by(&PresentedInvite::ConfirmedMailbox(invite)));
        assert!(stored.is_used_by(&PresentedInvite::ConfirmedHolder(invite)));
    }
}

// An outage, a refusal and a disabled service say nothing of who else could
// deliver, so neither the platform nor a mail from here takes over; and once
// the platform may have taken the notice, a site the domain publishes later
// is not told. Bug prevented: a second invitation sent on a timeout.
#[tokio::test]
async fn an_address_never_changes_its_authority() {
    for (domain, is_final) in [
        (Ok(DomainSite::Disabled), true),
        (Err(SiteLookupError::Refused("not served".into())), true),
        (Err(SiteLookupError::Unavailable("away".into())), false),
    ] {
        let sites = Sites::serving();
        *sites.domain.lock().unwrap() = domain.clone();
        let (n, invite, work) = mailed(&sites).await;
        match n.delivering.handler.handle(&work).await {
            WorkOutcome::Permanent(_) if is_final => {}
            WorkOutcome::Retry(_) if !is_final => {}
            other => panic!("{domain:?}: {other:?}"),
        }
        assert!(n.taken().await.is_empty() && sites.handed().is_empty());
        assert!(n.delivering.sent().is_empty(), "{domain:?}");
        assert_eq!(receiver(&n, invite).await, None, "{domain:?}");
    }

    let sites = Sites::serving();
    *sites.domain.lock().unwrap() = Ok(DomainSite::Unpublished);
    let (n, invite, work) = mailed(&sites).await;
    let lost = NoticeError::Unavailable("the answer was lost".into());
    n.platform.answers.lock().unwrap().push_back(lost);
    let handler = &n.delivering.handler;
    let outcome = handler.handle(&work).await;
    assert!(matches!(outcome, WorkOutcome::Retry(_)), "{outcome:?}");
    sites.moves_to(serving());
    assert_eq!(handler.handle(&work).await, WorkOutcome::Done(None));
    assert_eq!(n.taken().await.len(), 2);
    assert!(sites.handed().is_empty());
    assert_eq!(receiver(&n, invite).await, Some(InviteReceiver::Platform));
}

// An installation outside the federation mails an address itself, also when
// the address's domain publishes a site, and looks nothing up. Bug prevented:
// somebody else's DNS record stopping the mail of an installation that runs
// alone, or the domains it invites leaving it.
#[tokio::test]
async fn an_installation_outside_the_federation_mails_itself() {
    let sites = Sites::serving();
    let n = noticing_through(false, Some(sites.clone())).await;
    let to = || To::Email("kim@acme.example".into());
    let unable = n
        .invite_to(to(), true, false, "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d43")
        .await
        .unwrap_err();
    assert!(matches!(
        unable,
        EnrollmentError::NotConfigured("email_provider")
    ));
    n.invite_to(to(), true, true, "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d44")
        .await
        .unwrap();
    let [work] = &n.delivering.owed_deliveries().await[..] else {
        panic!("one delivery is owed");
    };
    let outcome = n.delivering.handler.handle(work).await;
    assert!(matches!(outcome, WorkOutcome::Done(_)), "{outcome:?}");
    assert_eq!(n.delivering.sent().len(), 1);
    assert!(sites.asked.lock().unwrap().is_empty());
    assert!(n.taken().await.is_empty() && sites.handed().is_empty());
}

// A member that cannot look up other sites, or was started without any way to
// reach the federation, or is given an address no lookup can be made for,
// refuses before an invitation exists, its own mail provider notwithstanding.
// Bug prevented: an enrolled installation taken for one that runs alone
// because its process was started differently.
#[tokio::test]
async fn a_member_refuses_an_address_it_cannot_route() {
    let to = |address: &str| To::Email(address.into());
    let blind = noticing_through(true, None).await;
    let key = "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d45";
    for noticed in [true, false] {
        let refused = blind.invite_to(to("kim@acme.example"), noticed, true, key);
        let refused = refused.await;
        assert!(
            matches!(refused, Err(EnrollmentError::NotConfigured("federation"))),
            "{noticed}: {refused:?}"
        );
    }
    let n = noticing_through(true, Some(Sites::serving())).await;
    let refused = n.invite_to(to("kim@acme"), true, true, key).await;
    assert!(matches!(
        refused.unwrap_err(),
        EnrollmentError::InvalidField {
            field: "destination.email",
            ..
        }
    ));
    for n in [blind, n] {
        assert!(n.delivering.owed_deliveries().await.is_empty());
    }
}

// A name whose domain part is no full DNS domain names nobody's user: a
// wrong field, and nothing is created or looked up.
#[tokio::test]
async fn a_name_without_a_full_domain_is_refused() {
    let sites = Sites::serving();
    let n = noticing_through(true, Some(sites.clone())).await;
    for name in [
        "kim#acme",
        "kim#",
        "kim#acme.example.",
        "kim#a..example",
        "#acme.example",
    ] {
        let refused = n
            .invite(name, true, "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d42")
            .await
            .unwrap_err();
        assert!(
            matches!(
                refused,
                EnrollmentError::InvalidField {
                    field: "destination.federated_username",
                    ..
                }
            ),
            "{name}: {refused:?}"
        );
    }
    assert!(n.delivering.owed_deliveries().await.is_empty());
    assert!(sites.asked.lock().unwrap().is_empty());
}
