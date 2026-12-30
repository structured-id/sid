// SPDX-License-Identifier: AGPL-3.0-only
//! A recipient over a real store (SQLite, in memory): what it accepts under
//! the platform set it holds, and what the published status takes back.

use std::sync::atomic::AtomicUsize;
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer;
use serde_json::json;
use sid_core::models::OfflineLimits;
use sid_plugin::platform_ca::PlatformCa;
use sid_storage::sqlite::SqliteBackend;

use super::*;
use crate::binding_passport::AssuranceLevel;
use crate::presentation::signing_input;
use crate::test_support::{fixture, key};

/// The holder's end entity key the fixed passports certify, and a key no
/// certificate of the tests names.
const HOLDER: u8 = 4;
const STRANGER: u8 = 3;

/// The serials the test certificates carry.
const ORGANIZATION_SERIAL: u32 = 3;
const PASSPORT_SERIAL: u32 = 9;

const CHALLENGE: &str = "nonce-of-the-pending-entry";
const DOMAIN: &str = "https://recipient.sid.example.com/auth/federation/callback";

fn source() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0a0a)
}

fn recipient_org() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0b0b)
}

fn binding() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_7c1e_7b2a_9d4e_3f5a_6b7c_8d9e)
}

/// The platform intermediate: it signs certificates and revocation lists
/// and names its key `[2; 20]`.
fn intermediate() -> Vec<u8> {
    fixture("platform/intermediate")
}

/// The authority of the source organization under the intermediate, naming
/// its key `[3; 20]`.
fn organization_ca() -> Vec<u8> {
    crate::test_support::organization_ca(source())
}

/// A Personal passport: issued by the platform intermediate itself.
fn personal() -> Vec<u8> {
    crate::test_support::personal(binding(), recipient_org()).certificate
}

/// A Corporate passport: issued by the source organization's authority.
fn corporate() -> Vec<u8> {
    crate::test_support::corporate(source(), binding(), recipient_org()).certificate
}

fn stated(source_org: Option<Uuid>) -> Passport {
    Passport {
        binding_id: binding(),
        source_org,
        merkle_root: [7; 32],
        assurance_level: AssuranceLevel::Loa2,
    }
}

/// The intermediate's list `number`, revoking `serials`.
fn platform_list(number: u8, serials: &[u32]) -> Vec<u8> {
    crate::test_support::platform_crl(number, serials)
}

/// The organization authority's list `number`, revoking `serials`.
fn organization_list(number: u8, serials: &[u32]) -> Vec<u8> {
    crate::test_support::organization_status(source(), number, serials)
}

/// The recipient test fixture `name`.
fn recipient_fixture(name: &str) -> Vec<u8> {
    fixture(&format!("recipient/{name}"))
}

fn epoch(at: SystemTime) -> i64 {
    at.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// The platform's set at `revision`: the intermediate as generation 1 in
/// `state`. Its status is read apart: see [`hold`].
fn set(revision: u64, state: PlatformCaState) -> PlatformCaSet {
    set_at(revision, state, SystemTime::now())
}

/// 2026-01-01T00:00:00Z: where the fixtures' validity starts, and the
/// instant the tests of a short list window are set at.
fn start() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_225_600)
}

/// [`set`] as issued a minute before `now`, for an hour.
fn set_at(revision: u64, state: PlatformCaState, now: SystemTime) -> PlatformCaSet {
    PlatformCaSet {
        revision,
        generations: vec![PlatformCa {
            generation: 1,
            certificate: intermediate(),
            state,
            overlap_end: None,
        }],
        issued_at: epoch(now) - 60,
        next_update: epoch(now) + 3600,
    }
}

/// Have `recipient` hold the set at `revision` in `state` and, read apart
/// from it as a recipient reads it, the generation's list `crl` when given.
async fn hold(
    recipient: &Recipient,
    revision: u64,
    state: PlatformCaState,
    crl: Option<Vec<u8>>,
) -> Result<(), RecipientError> {
    let set = set(revision, state);
    recipient.record_platform_cas(&set).await?;
    if let Some(crl) = crl {
        recipient
            .record_platform_ca_crl(&set.generations[0], &crl)
            .await?;
    }
    Ok(())
}

async fn store() -> Arc<SqliteBackend> {
    Arc::new(SqliteBackend::new_in_memory().await.unwrap())
}

async fn recipient() -> Recipient {
    Recipient::new(store().await, ClassicalVerdict)
}

/// Every absence of status permitted: for the tests whose subject is the
/// path, the anchors or the publication, not what is known of withdrawals.
const RELAXED: StatusPolicy = StatusPolicy {
    issuer: StatusRequirement::Offline(OfflineLimits::ANY),
    authorities: StatusRequirement::Offline(OfflineLimits::ANY),
};

/// A list in its time required of the passport's issuer and of every
/// authority above it.
const STRICT: StatusPolicy = StatusPolicy {
    issuer: StatusRequirement::Fresh,
    authorities: StatusRequirement::Fresh,
};

async fn accept_under(
    recipient: &Recipient,
    certificate: &[u8],
    chain: &[Vec<u8>],
    policy: &StatusPolicy,
) -> Result<Accepted, RecipientError> {
    recipient
        .accept_passport(certificate, chain, policy, SystemTime::now())
        .await
}

/// The passport accepted with no status required: see [`RELAXED`].
async fn accept(
    recipient: &Recipient,
    certificate: &[u8],
    chain: &[Vec<u8>],
) -> Result<Passport, RecipientError> {
    accept_under(recipient, certificate, chain, &RELAXED)
        .await
        .map(|accepted| accepted.passport)
}

/// The passport accepted only on lists in their time: see [`STRICT`].
async fn accept_strict(
    recipient: &Recipient,
    certificate: &[u8],
    chain: &[Vec<u8>],
) -> Result<Passport, RecipientError> {
    accept_under(recipient, certificate, chain, &STRICT)
        .await
        .map(|accepted| accepted.passport)
}

async fn record_organization_list(recipient: &Recipient, crl: &[u8]) -> Result<(), RecipientError> {
    recipient
        .record_issuer_status(
            ContextAllocation::Development,
            source(),
            &organization_ca(),
            &[],
            crl,
            SystemTime::now(),
        )
        .await
}

/// Bug prevented: an installation that was never given the platform's set
/// accepting whatever chain it is shown. Without a held set nothing is
/// accepted, and that is evidence missing, not the identity refused.
#[tokio::test]
async fn nothing_is_accepted_without_a_held_set() {
    let recipient = recipient().await;
    let refused = accept(&recipient, &personal(), &[]).await.unwrap_err();
    assert!(matches!(
        refused,
        RecipientError::Platform(PlatformCaError::NotProvisioned)
    ));
    assert!(refused.undecided());
}

/// A Personal passport, issued by a platform intermediate the held set
/// admits, is accepted; and the recipient reads from its held anchors which
/// identifier allocation to verify under.
#[tokio::test]
async fn a_personal_passport_is_accepted_under_the_held_set() {
    let recipient = recipient().await;
    assert_eq!(
        recipient
            .record_platform_cas(&set(1, PlatformCaState::Active))
            .await
            .unwrap(),
        Applied::Current
    );
    assert_eq!(
        recipient
            .platform_allocation(SystemTime::now())
            .await
            .unwrap(),
        Some(ContextAllocation::Development)
    );
    let passport = accept(&recipient, &personal(), &[]).await.unwrap();
    assert_eq!(passport, stated(None));
    // The same passport again is answered from the accepted path.
    assert_eq!(
        accept(&recipient, &personal(), &[]).await.unwrap(),
        passport
    );
}

/// What a Corporate passport is accepted on is the installation's policy,
/// and each case has its own outcome.
///
/// The strict policy needs a list in its time from both issuers: the
/// platform generation's of the organization's authority, and that
/// authority's of the passport. Each missing list is evidence missing, not
/// a refusal. The default needs only the passport issuer's list and takes
/// the authorities above on what is held. The offline policy admits with
/// neither, and says so: the status is reported unknown, never fresh.
///
/// Bug prevented: a Corporate passport accepted on its signatures alone
/// when the installation requires status; an installation that cannot
/// reach the platform refusing everyone although its policy permits it;
/// unknown status reported as shown good.
#[tokio::test]
async fn a_corporate_passport_is_accepted_as_the_policy_says() {
    let recipient = recipient().await;
    let chain = [organization_ca()];
    let default = StatusPolicy::default();
    hold(&recipient, 1, PlatformCaState::Active, None)
        .await
        .unwrap();

    // Nothing held of either issuer.
    let refused = accept_strict(&recipient, &corporate(), &chain)
        .await
        .unwrap_err();
    assert!(matches!(
        refused,
        RecipientError::Status(StatusRefusal::Unavailable)
    ));
    assert!(refused.undecided());
    let refused = accept_under(&recipient, &corporate(), &chain, &default)
        .await
        .unwrap_err();
    assert!(matches!(refused, RecipientError::PassportStatusUnavailable));
    assert!(refused.undecided());
    let offline = accept_under(&recipient, &corporate(), &chain, &RELAXED)
        .await
        .unwrap();
    assert_eq!(offline.passport, stated(Some(source())));
    assert_eq!(offline.issuer, StatusEvidence::Unknown);
    assert_eq!(offline.authorities, Some(StatusEvidence::Unknown));

    // An offline policy that does not permit a missing list admits nothing
    // on one: nothing is permitted by not being mentioned.
    let stale_only = StatusPolicy {
        issuer: StatusRequirement::Offline(OfflineLimits {
            missing: false,
            max_stale: None,
        }),
        authorities: RELAXED.authorities,
    };
    assert!(matches!(
        accept_under(&recipient, &corporate(), &chain, &stale_only).await,
        Err(RecipientError::PassportStatusUnavailable)
    ));

    // The platform's list arrives: the organization's authority stands.
    hold(
        &recipient,
        2,
        PlatformCaState::Active,
        Some(platform_list(1, &[])),
    )
    .await
    .unwrap();
    let refused = accept_strict(&recipient, &corporate(), &chain)
        .await
        .unwrap_err();
    assert!(matches!(refused, RecipientError::PassportStatusUnavailable));
    assert!(refused.undecided());

    // The organization's list arrives: every policy accepts, as fresh.
    record_organization_list(&recipient, &organization_list(1, &[]))
        .await
        .unwrap();
    for policy in [&STRICT, &default, &RELAXED, &stale_only] {
        let accepted = accept_under(&recipient, &corporate(), &chain, policy)
            .await
            .unwrap();
        assert_eq!(accepted.passport, stated(Some(source())));
        assert_eq!(accepted.issuer, StatusEvidence::Fresh);
        assert_eq!(accepted.authorities, Some(StatusEvidence::Fresh));
    }
}

/// A correctly signed list issued later than now is not yet its issuer's
/// status: it is refused, nothing is held, and the passport stays
/// undecided. Bug prevented: a list from an issuer whose clock runs ahead
/// counted as fresh, and by its higher number kept the current list out.
#[tokio::test]
async fn a_list_issued_in_the_future_is_not_held() {
    let recipient = recipient().await;
    let chain = [organization_ca()];
    hold(
        &recipient,
        1,
        PlatformCaState::Active,
        Some(platform_list(1, &[])),
    )
    .await
    .unwrap();
    let early = recipient_fixture("organization-list-future");
    let refused = record_organization_list(&recipient, &early).await;
    assert!(
        matches!(refused, Err(RecipientError::Invalid { field: "crl", .. })),
        "{refused:?}"
    );
    assert!(matches!(
        accept_strict(&recipient, &corporate(), &chain).await,
        Err(RecipientError::PassportStatusUnavailable)
    ));
    // The current list is still taken after it.
    record_organization_list(&recipient, &organization_list(1, &[]))
        .await
        .unwrap();
    accept_strict(&recipient, &corporate(), &chain)
        .await
        .unwrap();
}

/// The classical verdict on lists their issuer signs only when they are
/// read: each verified list states the moment of its reading as its issue
/// time.
struct IssuedWhenRead;

impl Verdict for IssuedWhenRead {
    type Path<'a> = Classical;

    fn path(&self) -> Classical {
        Classical
    }

    fn status(&self, crl: &[u8], issuer: &[u8]) -> Result<IssuedStatus, StatusError> {
        let verified = ClassicalVerdict.status(crl, issuer)?;
        Ok(IssuedStatus {
            this_update: SystemTime::now(),
            ..verified
        })
    }

    fn proof(&self, envelope: &Envelope, certificate: &[u8]) -> Result<(), PresentationError> {
        ClassicalVerdict.proof(envelope, certificate)
    }
}

/// A list its organization issues while the recipient reads it, after the
/// sign-in began, decides that sign-in. Bug prevented: the list's issue time
/// compared with the sign-in's start, so a list signed on that very read was
/// refused as one from the future, and the backoff then refused the retry.
#[tokio::test]
async fn a_list_issued_during_the_sign_in_decides_it() {
    let published = Published::of(Ok(Some(organization_publication(organization_list(
        1,
        &[],
    )))));
    let recipient = Recipient::new(store().await, IssuedWhenRead)
        .with_organization_publications(published.clone());
    crate::test_support::hold_platform(&recipient, 1, &[]).await;
    // The sign-in began a second before its list is read.
    let began = SystemTime::now() - Duration::from_secs(1);
    let accepted = recipient
        .accept_passport(&corporate(), &[organization_ca()], &STRICT, began)
        .await
        .unwrap();
    assert_eq!(accepted.passport, stated(Some(source())));
    assert_eq!(accepted.issuer, StatusEvidence::Fresh);
    assert_eq!(published.reads(), 1);
}

/// What an organization's installation publishes: its CA generations and,
/// served apart, generation 1's list.
#[derive(Clone)]
struct OrganizationPublished {
    set: PlatformCaSet,
    crl: Vec<u8>,
}

/// An issuing organization's publication as a test serves it: one answer,
/// and how often it was read (the set and its list together count once).
struct Published {
    answer: std::sync::Mutex<Result<Option<OrganizationPublished>, String>>,
    reads: AtomicUsize,
    /// The addresses each read was offered as discovered, in order.
    discovered: std::sync::Mutex<Vec<Vec<Mount>>>,
}

impl Published {
    fn of(answer: Result<Option<OrganizationPublished>, String>) -> Arc<Self> {
        Arc::new(Self {
            answer: std::sync::Mutex::new(answer),
            reads: AtomicUsize::new(0),
            discovered: std::sync::Mutex::default(),
        })
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn discovered(&self) -> Vec<Vec<Mount>> {
        self.discovered.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl OrganizationPublications for Published {
    async fn issuer_status(
        &self,
        organization: Uuid,
        issuer: &[u8],
        discovered: &[Mount],
    ) -> Result<Option<PublishedIssuer>, String> {
        assert_eq!(organization, source(), "the passport's own organization");
        assert_eq!(issuer, organization_ca(), "the passport's issuer");
        self.discovered.lock().unwrap().push(discovered.to_vec());
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.answer.lock().unwrap().clone().map(|published| {
            published.map(|p| PublishedIssuer {
                publication: p.set,
                crl: p.crl,
            })
        })
    }

    async fn authorities(&self, issuer: &str) -> Result<Vec<Vec<u8>>, String> {
        assert_eq!(issuer, SOURCE_ISSUER);
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.answer.lock().unwrap().clone().map(|published| {
            published.map_or_else(Vec::new, |p| {
                p.set
                    .generations
                    .into_iter()
                    .map(|g| g.certificate)
                    .collect()
            })
        })
    }
}

/// The issuer of the installation [`Published`] speaks for.
const SOURCE_ISSUER: &str = "https://source.sid.example.com/i/0123456789abcdef0123456789abcdef";

// An installation holds exactly the authorities its own publication lists.
// What it was seen to hold is not read again; an unreadable publication
// establishes nothing and is asked again only after the backoff; a
// recipient reading no publications establishes none. Bug prevented: a
// sibling installation of the organization taken for the one that issued,
// or an outage read as "not this one".
#[tokio::test]
async fn an_installation_holds_the_authorities_it_publishes() {
    let own = issuer_name(&organization_ca());
    let published = Published::of(Ok(Some(organization_publication(organization_list(
        1,
        &[],
    )))));
    let reading = recipient()
        .await
        .with_organization_publications(published.clone());
    assert_eq!(reading.holds_authority(SOURCE_ISSUER, &own).await, Ok(true));
    assert_eq!(reading.holds_authority(SOURCE_ISSUER, &own).await, Ok(true));
    assert_eq!(published.reads(), 1);
    assert_eq!(
        reading.holds_authority(SOURCE_ISSUER, &[7; 32]).await,
        Ok(false)
    );

    let down = Published::of(Err("down".into()));
    let unread = recipient()
        .await
        .with_organization_publications(down.clone());
    for _ in 0..2 {
        assert_eq!(
            unread.holds_authority(SOURCE_ISSUER, &own).await,
            Err("down".to_owned())
        );
    }
    assert_eq!(down.reads(), 1);

    assert_eq!(
        recipient().await.holds_authority(SOURCE_ISSUER, &own).await,
        Ok(false)
    );
}

/// An organization's publications during a rotation: the source's current
/// authority is published with its list, any other certificate's
/// publication fails, counting the reads of each.
struct Rotating {
    current: OrganizationPublished,
    reads: std::sync::Mutex<Vec<bool>>,
}

#[async_trait::async_trait]
impl OrganizationPublications for Rotating {
    async fn issuer_status(
        &self,
        organization: Uuid,
        issuer: &[u8],
        _discovered: &[Mount],
    ) -> Result<Option<PublishedIssuer>, String> {
        assert_eq!(organization, source());
        let current = issuer == organization_ca();
        self.reads.lock().unwrap().push(current);
        if current {
            Ok(Some(PublishedIssuer {
                publication: self.current.set.clone(),
                crl: self.current.crl.clone(),
            }))
        } else {
            Err("the old generation's publication is down".into())
        }
    }

    async fn authorities(&self, _issuer: &str) -> Result<Vec<Vec<u8>>, String> {
        unreachable!("no copy is asked about here")
    }
}

// A failing publication of one of an organization's generations keeps its
// backoff to that generation: the current authority's list is still read
// at once, while the failing one is not asked again within the backoff and
// is asked again after it. Bug prevented: an old generation's outage during
// a rotation leaving the organization's current passports and field signers
// without status for the whole backoff.
#[tokio::test]
async fn a_failing_generation_does_not_hold_back_the_current_one() {
    let publications = Arc::new(Rotating {
        current: organization_publication(organization_list(1, &[])),
        reads: std::sync::Mutex::default(),
    });
    let recipient = recipient()
        .await
        .with_organization_publications(publications.clone());
    hold(
        &recipient,
        1,
        PlatformCaState::Active,
        Some(platform_list(1, &[])),
    )
    .await
    .unwrap();
    let now = SystemTime::now();
    let old = vec![0x30, 0x00];
    let refresh = |issuer: Vec<u8>, at: SystemTime| {
        let recipient = &recipient;
        async move {
            recipient
                .refresh_issuer_status(
                    ContextAllocation::Development,
                    source(),
                    (&issuer, &[]),
                    None,
                    (&STRICT, at),
                )
                .await
        }
    };
    assert!(
        !refresh(old.clone(), now).await,
        "the old generation is down"
    );
    assert!(
        refresh(organization_ca(), now).await,
        "the current one is read at once"
    );
    assert!(!refresh(old.clone(), now + Duration::from_secs(1)).await);
    assert_eq!(
        *publications.reads.lock().unwrap(),
        [false, true],
        "the failing one is not asked again within its backoff"
    );
    let later = now + Duration::from_secs(u64::try_from(SOURCE_BACKOFF).unwrap() + 1);
    assert!(!refresh(old, later).await);
    assert_eq!(
        publications.reads.lock().unwrap().len(),
        3,
        "asked again after it"
    );
}

// A passport accepted on unknown status because its organization's
// publication was down is kept no longer than the next read the backoff
// permits: once the publication answers again, the next acceptance after
// the backoff reads it, and the list revoking the passport refuses it.
// Bug prevented: a recovered publication never read for a passport kept
// on unknown status until the kept answer ended.
#[tokio::test]
async fn an_answer_kept_on_unknown_status_ends_at_the_next_read() {
    let chain = [organization_ca()];
    let offline = StatusPolicy {
        issuer: StatusRequirement::Offline(OfflineLimits::ANY),
        authorities: StatusRequirement::Offline(OfflineLimits::ANY),
    };
    let published = Published::of(Err("the publication is down".into()));
    let recipient = recipient()
        .await
        .with_organization_publications(published.clone());
    hold(
        &recipient,
        1,
        PlatformCaState::Active,
        Some(platform_list(1, &[])),
    )
    .await
    .unwrap();
    let now = SystemTime::now();
    let at = |at: SystemTime| {
        let (recipient, chain, offline) = (&recipient, &chain, &offline);
        async move {
            recipient
                .accept_passport(&corporate(), chain, offline, at)
                .await
        }
    };
    let accepted = at(now).await.unwrap();
    assert_eq!(accepted.issuer, StatusEvidence::Unknown);
    *published.answer.lock().unwrap() = Ok(Some(organization_publication(organization_list(
        1,
        &[PASSPORT_SERIAL],
    ))));
    let after = now + Duration::from_secs(u64::try_from(SOURCE_BACKOFF).unwrap() + 1);
    assert!(matches!(
        at(after).await,
        Err(RecipientError::PassportRevoked)
    ));
}

/// The organization's publication: its authority as generation 1, and
/// that generation's list `crl` served apart.
fn organization_publication(crl: Vec<u8>) -> OrganizationPublished {
    let now = epoch(SystemTime::now());
    OrganizationPublished {
        set: PlatformCaSet {
            revision: 1,
            generations: vec![PlatformCa {
                generation: 1,
                certificate: organization_ca(),
                state: PlatformCaState::Active,
                overlap_end: None,
            }],
            issued_at: now,
            next_update: now + 3600,
        },
        crl,
    }
}

/// An offline allowance does not stop a reachable list from being read: a
/// recipient whose policy admits missing issuer status still reads the
/// organization's publication when it holds no current list, and the list
/// revoking the passport refuses it. Bug prevented: a recipient under an
/// offline policy admitting a revoked passport indefinitely because it never
/// looked at a list it could read.
#[tokio::test]
async fn an_offline_policy_still_reads_a_reachable_list() {
    let chain = [organization_ca()];
    let offline = StatusPolicy {
        issuer: StatusRequirement::Offline(OfflineLimits::ANY),
        authorities: StatusRequirement::Offline(OfflineLimits::ANY),
    };
    let revoking = Published::of(Ok(Some(organization_publication(organization_list(
        1,
        &[PASSPORT_SERIAL],
    )))));
    let recipient = recipient()
        .await
        .with_organization_publications(revoking.clone());
    hold(
        &recipient,
        1,
        PlatformCaState::Active,
        Some(platform_list(1, &[])),
    )
    .await
    .unwrap();
    assert!(matches!(
        accept_under(&recipient, &corporate(), &chain, &offline).await,
        Err(RecipientError::PassportRevoked)
    ));
    assert_eq!(revoking.reads(), 1);
}

/// A Corporate passport whose organization's list is not held is decided
/// on the list the organization publishes now, read where the installation
/// knows its publication: a list without the passport admits it as fresh
/// and is held from then on, one revoking it refuses it. Where no
/// publication is known, or reading it fails, the passport stays undecided,
/// and a failing publication is not read again at once. Bug prevented: the
/// default policy never admitting another organization's employee, because
/// nothing ever brought that organization's list to the recipient.
#[tokio::test]
async fn an_organizations_list_is_read_from_its_publication() {
    let chain = [organization_ca()];
    let with = |published: Arc<Published>| async move {
        let recipient = recipient().await.with_organization_publications(published);
        hold(
            &recipient,
            1,
            PlatformCaState::Active,
            Some(platform_list(1, &[])),
        )
        .await
        .unwrap();
        recipient
    };

    let published = Published::of(Ok(Some(organization_publication(organization_list(
        1,
        &[],
    )))));
    let recipient = with(published.clone()).await;
    let accepted = accept_under(&recipient, &corporate(), &chain, &STRICT)
        .await
        .unwrap();
    assert_eq!(accepted.issuer, StatusEvidence::Fresh);
    // Held now: the next sign-in reads nothing.
    accept_strict(&recipient, &corporate(), &chain)
        .await
        .unwrap();
    assert_eq!(published.reads(), 1);

    let revoking = Published::of(Ok(Some(organization_publication(organization_list(
        2,
        &[PASSPORT_SERIAL],
    )))));
    let recipient = with(revoking).await;
    assert!(matches!(
        accept_strict(&recipient, &corporate(), &chain).await,
        Err(RecipientError::PassportRevoked)
    ));

    let unknown = Published::of(Ok(None));
    let recipient = with(unknown).await;
    assert!(matches!(
        accept_strict(&recipient, &corporate(), &chain).await,
        Err(RecipientError::PassportStatusUnavailable)
    ));

    let failing = Published::of(Err("unreachable".into()));
    let recipient = with(failing.clone()).await;
    for _ in 0..2 {
        assert!(matches!(
            accept_strict(&recipient, &corporate(), &chain).await,
            Err(RecipientError::PassportStatusUnavailable)
        ));
    }
    assert_eq!(
        failing.reads(),
        1,
        "a failing publication is not read at once again"
    );
}

/// The entry the issuing site's participant certificate of the tests
/// registers.
const ISSUER_MOUNT: &str = "https://b.sid.example.com";

/// The enrollment of the source organization's site, entered at
/// [`ISSUER_MOUNT`], under the platform intermediate.
fn issuer_site() -> SiteEnrollment {
    SiteEnrollment {
        certificate: crate::test_support::enroll(
            source(),
            site(),
            &crate::test_support::site_public_key(crate::test_support::SITE_KEY),
            &[ISSUER_MOUNT],
        ),
        chain: Vec::new(),
    }
}

/// A Corporate passport accepted with `site` received beside it.
async fn accept_beside(
    recipient: &Recipient,
    site: Option<&SiteEnrollment>,
    policy: &StatusPolicy,
    at: SystemTime,
) -> Result<Accepted, RecipientError> {
    recipient
        .accept_issued((&corporate(), &[organization_ca()]), site, policy, at)
        .await
}

/// The issuing installation's participant certificate received with a
/// passport says where its organization publishes: with no connection to
/// that organization the list is read there first (a cold read), held, and
/// a later sign-in with a new challenge reads nothing while it is current;
/// once the publication is gone the held list still decides, and a list
/// revoking the passport refuses it. A participant certificate of another
/// organization names no address of this one. Bug prevented: a recipient
/// reached through an intermediary never finding the issuing organization's
/// status, or reading it at an address a third party's certificate names.
#[tokio::test]
async fn the_issuing_site_says_where_its_organization_publishes() {
    let published = Published::of(Ok(Some(organization_publication(organization_list(
        1,
        &[],
    )))));
    let with = |published: Arc<Published>| async move {
        let installed = recipient().await.with_organization_publications(published);
        hold(
            &installed,
            1,
            PlatformCaState::Active,
            Some(platform_list(1, &[])),
        )
        .await
        .unwrap();
        installed
    };
    let reading = with(published.clone()).await;
    let now = SystemTime::now();
    let accepted = accept_beside(&reading, Some(&issuer_site()), &STRICT, now)
        .await
        .unwrap();
    assert_eq!(accepted.issuer, StatusEvidence::Fresh);
    assert_eq!(
        published.discovered(),
        [vec![Mount::parse(ISSUER_MOUNT).unwrap()]],
        "the cold read goes to the issuing site's own entry"
    );
    // Held: a new sign-in of the same passport reads nothing.
    accept_beside(&reading, Some(&issuer_site()), &STRICT, now)
        .await
        .unwrap();
    assert_eq!(published.reads(), 1);
    // The publication gone, what is held still decides.
    *published.answer.lock().unwrap() = Err("the issuing site is down".into());
    let offline = accept_beside(&reading, Some(&issuer_site()), &STRICT, now)
        .await
        .unwrap();
    assert_eq!(offline.issuer, StatusEvidence::Fresh);

    // A known withdrawal read there refuses it.
    let revoking = with(Published::of(Ok(Some(organization_publication(
        organization_list(2, &[PASSPORT_SERIAL]),
    )))))
    .await;
    assert!(matches!(
        accept_beside(&revoking, Some(&issuer_site()), &STRICT, now).await,
        Err(RecipientError::PassportRevoked)
    ));

    // Another organization's participant certificate names no address.
    let elsewhere = Published::of(Ok(None));
    let unlocated = with(elsewhere.clone()).await;
    assert!(matches!(
        accept_beside(
            &unlocated,
            Some(&SiteEnrollment {
                certificate: enrolled(),
                chain: Vec::new(),
            }),
            &STRICT,
            now
        )
        .await,
        Err(RecipientError::PassportStatusUnavailable)
    ));
    assert_eq!(elsewhere.discovered(), [Vec::<Mount>::new()]);
}

/// A Personal passport is issued by the platform generation itself, so its
/// status is that generation's list. The default asks for it in its time;
/// without one the passport is not decided, and the offline policy admits
/// it as unknown. A passport the generation withdrew is refused under every
/// policy. Bug prevented: a withdrawn Personal passport signing in because
/// only Corporate passports were ever checked against a list.
#[tokio::test]
async fn a_personal_passport_stands_by_its_generations_list() {
    let recipient = recipient().await;
    let default = StatusPolicy::default();
    hold(&recipient, 1, PlatformCaState::Active, None)
        .await
        .unwrap();
    let undecided = accept_under(&recipient, &personal(), &[], &default)
        .await
        .unwrap_err();
    assert!(matches!(
        undecided,
        RecipientError::PassportStatusUnavailable
    ));
    assert!(undecided.undecided());
    let offline = accept_under(&recipient, &personal(), &[], &RELAXED)
        .await
        .unwrap();
    assert_eq!(offline.issuer, StatusEvidence::Unknown);

    hold(
        &recipient,
        2,
        PlatformCaState::Active,
        Some(platform_list(1, &[])),
    )
    .await
    .unwrap();
    let fresh = accept_under(&recipient, &personal(), &[], &default)
        .await
        .unwrap();
    assert_eq!(fresh.passport, stated(None));
    assert_eq!(fresh.issuer, StatusEvidence::Fresh);

    // The generation withdraws the passport.
    hold(
        &recipient,
        3,
        PlatformCaState::Active,
        Some(platform_list(2, &[PASSPORT_SERIAL])),
    )
    .await
    .unwrap();
    for policy in [&STRICT, &default, &RELAXED] {
        let refused = accept_under(&recipient, &personal(), &[], policy)
            .await
            .unwrap_err();
        assert!(matches!(refused, RecipientError::PassportRevoked));
        assert!(!refused.undecided());
    }
}

/// A list past its time is no evidence under the strict requirement, and
/// under the offline one it admits only within the age the policy names:
/// stale, never fresh. What it revoked stays revoked at any age.
#[tokio::test]
async fn an_expired_list_admits_only_within_the_policys_age() {
    let recipient = recipient().await;
    let chain = [organization_ca()];
    // The whole test is set at the fixtures' start, where the source's list
    // is evidence for an hour; the set is issued then too.
    let set = set_at(1, PlatformCaState::Active, start());
    recipient.record_platform_cas(&set).await.unwrap();
    recipient
        .record_platform_ca_crl(&set.generations[0], &platform_list(1, &[]))
        .await
        .unwrap();
    recipient
        .record_issuer_status(
            ContextAllocation::Development,
            source(),
            &organization_ca(),
            &[],
            &recipient_fixture("organization-list-hour"),
            start() + Duration::from_secs(60),
        )
        .await
        .unwrap();
    // Two hours on: the list is stale by about an hour, the set past its
    // time too.
    let later = start() + Duration::from_secs(2 * 3600);
    let at = |policy: StatusPolicy| {
        let (recipient, chain) = (&recipient, &chain);
        async move {
            recipient
                .accept_passport(&corporate(), chain, &policy, later)
                .await
        }
    };
    let aged = |max_stale| StatusPolicy {
        issuer: StatusRequirement::Offline(OfflineLimits {
            missing: false,
            max_stale,
        }),
        authorities: RELAXED.authorities,
    };
    assert!(matches!(
        at(StatusPolicy::default()).await,
        Err(RecipientError::PassportStatusUnavailable)
    ));
    // Stale by about an hour: within a day's limit, beyond a minute's.
    let stale = at(aged(Some(86_400))).await.unwrap();
    assert_eq!(stale.issuer, StatusEvidence::Stale);
    assert_eq!(stale.authorities, Some(StatusEvidence::Stale));
    assert_eq!(at(aged(None)).await.unwrap().issuer, StatusEvidence::Stale);
    assert!(matches!(
        at(aged(Some(60))).await,
        Err(RecipientError::PassportStatusUnavailable)
    ));
}

/// The platform's set past its refresh time still anchors under a policy
/// that takes the authorities on what is held, and is not decided on under
/// one that requires a current set. Bug prevented: the certificates an
/// installation was shipped with ceasing to verify an hour after its last
/// contact with the platform.
#[tokio::test]
async fn a_set_past_its_refresh_time_anchors_by_policy() {
    let recipient = recipient().await;
    hold(
        &recipient,
        1,
        PlatformCaState::Active,
        Some(platform_list(1, &[])),
    )
    .await
    .unwrap();
    let later = SystemTime::now() + Duration::from_secs(2 * 3600);
    let at = |policy: StatusPolicy| {
        let recipient = &recipient;
        async move {
            recipient
                .accept_passport(&personal(), &[], &policy, later)
                .await
        }
    };
    let offline = at(RELAXED).await.unwrap();
    assert_eq!(offline.passport, stated(None));
    assert_eq!(offline.authorities, Some(StatusEvidence::Stale));
    let strict = at(STRICT).await.unwrap_err();
    assert!(matches!(strict, RecipientError::PlatformSetStale));
    assert!(strict.undecided());
}

/// Bug prevented: a passport still accepted after its organization's
/// authority was revoked by the platform. The authority's passports are
/// refused, a new one included, and so is a list it publishes.
#[tokio::test]
async fn a_revoked_organization_authority_takes_its_passports_along() {
    let recipient = recipient().await;
    hold(
        &recipient,
        1,
        PlatformCaState::Active,
        Some(platform_list(1, &[ORGANIZATION_SERIAL])),
    )
    .await
    .unwrap();
    let refused = accept(&recipient, &corporate(), &[organization_ca()])
        .await
        .unwrap_err();
    assert!(matches!(
        refused,
        RecipientError::Status(StatusRefusal::Revoked)
    ));
    assert!(!refused.undecided());
    assert!(matches!(
        record_organization_list(&recipient, &organization_list(1, &[])).await,
        Err(RecipientError::Status(StatusRefusal::Revoked))
    ));
}

/// Bug prevented: an accepted path reused after its passport was revoked.
/// New status drops what was accepted before, and the revocation stays when
/// an older list without it is shown again.
#[tokio::test]
async fn a_revoked_passport_is_refused_though_accepted_before() {
    let recipient = recipient().await;
    let chain = [organization_ca()];
    hold(
        &recipient,
        1,
        PlatformCaState::Active,
        Some(platform_list(1, &[])),
    )
    .await
    .unwrap();
    record_organization_list(&recipient, &organization_list(1, &[]))
        .await
        .unwrap();
    accept(&recipient, &corporate(), &chain).await.unwrap();

    record_organization_list(&recipient, &organization_list(2, &[PASSPORT_SERIAL]))
        .await
        .unwrap();
    let refused = accept(&recipient, &corporate(), &chain).await.unwrap_err();
    assert!(matches!(refused, RecipientError::PassportRevoked));
    assert!(!refused.undecided());

    // The older list replayed brings nothing back.
    record_organization_list(&recipient, &organization_list(1, &[]))
        .await
        .unwrap();
    assert!(matches!(
        accept(&recipient, &corporate(), &chain).await,
        Err(RecipientError::PassportRevoked)
    ));
}

/// Bug prevented: a list accepted for where it came from. One signed with
/// another key than the organization authority's is not recorded.
#[tokio::test]
async fn a_list_of_another_key_is_not_recorded() {
    let recipient = recipient().await;
    hold(
        &recipient,
        1,
        PlatformCaState::Active,
        Some(platform_list(1, &[])),
    )
    .await
    .unwrap();
    let forged = recipient_fixture("organization-list-forged");
    assert!(matches!(
        record_organization_list(&recipient, &forged).await,
        Err(RecipientError::List(StatusError::Signature))
    ));
    // Nothing was taken from it: no status of the passport is held.
    assert!(matches!(
        accept_strict(&recipient, &corporate(), &[organization_ca()]).await,
        Err(RecipientError::PassportStatusUnavailable)
    ));
}

/// Bug prevented: a path accepted before a platform generation was
/// withdrawn staying accepted. A newer set that withdraws the generation
/// leaves no anchor, in this process at once.
#[tokio::test]
async fn a_withdrawn_generation_anchors_nothing() {
    let recipient = recipient().await;
    recipient
        .record_platform_cas(&set(1, PlatformCaState::Active))
        .await
        .unwrap();
    accept(&recipient, &personal(), &[]).await.unwrap();
    recipient
        .record_platform_cas(&set(2, PlatformCaState::Withdrawn))
        .await
        .unwrap();
    assert!(matches!(
        accept(&recipient, &personal(), &[]).await,
        Err(RecipientError::Path(PathError::NoAnchor))
    ));
    assert_eq!(
        recipient
            .platform_allocation(SystemTime::now())
            .await
            .unwrap(),
        None
    );
    // An older set listing it active again changes nothing.
    assert_eq!(
        recipient
            .record_platform_cas(&set(1, PlatformCaState::Active))
            .await
            .unwrap(),
        Applied::Stale
    );
    assert!(accept(&recipient, &personal(), &[]).await.is_err());
}

/// A set whose generation is no authority is refused whole, and a list that
/// is not that generation's is not recorded as its status.
#[tokio::test]
async fn a_malformed_set_is_not_held() {
    let recipient = recipient().await;
    let mut leaf = set(1, PlatformCaState::Active);
    leaf.generations[0].certificate = personal();
    assert!(matches!(
        recipient.record_platform_cas(&leaf).await,
        Err(RecipientError::Invalid {
            field: "generations.certificate",
            ..
        })
    ));
    let generation = &set(1, PlatformCaState::Active).generations[0];
    assert!(matches!(
        recipient
            .record_platform_ca_crl(generation, &organization_list(1, &[]))
            .await,
        Err(RecipientError::Invalid { field: "crl", .. })
    ));
    assert!(matches!(
        accept(&recipient, &personal(), &[]).await,
        Err(RecipientError::Platform(PlatformCaError::NotProvisioned))
    ));
}

/// The statement the holder signs for the pending entry, presenting
/// `certificate` with `chain`, after `edit`.
fn statement(
    certificate: &[u8],
    chain: &[Vec<u8>],
    edit: impl FnOnce(&mut serde_json::Value),
) -> Vec<u8> {
    let holder = format!("did:sid:{}", binding());
    let x5c: Vec<String> = std::iter::once(certificate)
        .chain(chain.iter().map(Vec::as_slice))
        .map(|der| STANDARD.encode(der))
        .collect();
    let mut value = json!({
        "type": "SIDBindingPresentation",
        "version": 1,
        "purpose": "authentication",
        "recipient_org": recipient_org().to_string(),
        "created": epoch(SystemTime::now()),
        "challenge": CHALLENGE,
        "domain": DOMAIN,
        "holder": holder,
        "credential": {
            "subject": holder,
            "disclosure": null,
            "declined": [],
            "disclosed_fields": {},
            "attestations": {},
            "merkle_root": format!("0x{}", hex::encode([7u8; 32])),
            "proof": { "type": "X509CertificateChain", "x5c": x5c }
        }
    });
    edit(&mut value);
    value.to_string().into_bytes()
}

/// The presentation of `payload` with the ES256 proof of `signer`.
fn presented(payload: &[u8], signer: &SigningKey) -> Vec<u8> {
    let protected =
        URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"sid-binding-presentation+jws"}"#);
    let encoded = URL_SAFE_NO_PAD.encode(payload);
    let signature: p256::ecdsa::Signature = signer.sign(&signing_input(&protected, &encoded));
    json!({
        "payload": encoded,
        "signatures": [{
            "protected": protected,
            "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        }]
    })
    .to_string()
    .into_bytes()
}

fn expected() -> Expected<'static> {
    Expected {
        recipient: recipient_org(),
        binding: None,
        challenge: CHALLENGE,
        domain: DOMAIN,
        claims: &[],
        condition: None,
    }
}

/// Bug prevented: a copied passport signing someone in. The presentation
/// is accepted only signed by the passport's holder, for this pending
/// request, on a passport the recipient accepts. Asked through the trait a
/// service holds it by.
#[tokio::test]
async fn a_presentation_answers_one_pending_request() {
    let recipient = recipient().await;
    hold(
        &recipient,
        1,
        PlatformCaState::Active,
        Some(platform_list(1, &[])),
    )
    .await
    .unwrap();
    let identities: &dyn PresentedIdentities = &recipient;
    let accept = |jws: Vec<u8>| async move {
        identities
            .accept_presentation(
                &jws,
                None,
                &expected(),
                &StatusPolicy::default(),
                SystemTime::now(),
            )
            .await
    };
    let payload = statement(&personal(), &[], |_| {});
    let accepted = accept(presented(&payload, &key(HOLDER))).await.unwrap();
    assert_eq!(accepted.accepted.passport, stated(None));
    assert_eq!(accepted.accepted.issuer, StatusEvidence::Fresh);
    assert!(
        accepted.disclosed.is_empty(),
        "identity alone discloses no field"
    );
    // Signed by another key than the passport certifies.
    assert!(matches!(
        accept(presented(&payload, &key(STRANGER))).await,
        Err(RecipientError::Presentation(PresentationError::Signature))
    ));
    // The holder's answer to another request.
    let other = statement(&personal(), &[], |s| {
        s["challenge"] = json!("another-entry")
    });
    assert!(matches!(
        accept(presented(&other, &key(HOLDER))).await,
        Err(RecipientError::Presentation(PresentationError::Context(
            "request"
        )))
    ));
    // A Corporate passport whose issuers' status is not held is not decided,
    // whoever signed.
    let corporate = statement(&corporate(), &[organization_ca()], |_| {});
    let undecided = accept(presented(&corporate, &key(HOLDER)))
        .await
        .unwrap_err();
    assert!(undecided.undecided());
}

/// The configured publication, as a test answers it: the set, and generation
/// 1's list read apart, revoking nothing.
struct Publication {
    answer: Result<PlatformCaSet, String>,
    asked: AtomicUsize,
}

impl Publication {
    fn of(answer: Result<PlatformCaSet, String>) -> Arc<Self> {
        Arc::new(Self {
            answer,
            asked: AtomicUsize::new(0),
        })
    }
}

#[async_trait::async_trait]
impl PlatformCaSource for Publication {
    async fn fetch(&self, _endpoint: &url::Url) -> Result<PlatformCaSet, String> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        self.answer.clone()
    }

    async fn crl(&self, _endpoint: &url::Url, generation: u32) -> Result<Vec<u8>, String> {
        assert_eq!(generation, 1, "only a published generation's list is read");
        Ok(platform_list(1, &[]))
    }
}

const PUBLICATION: &str = "https://platform.sid.example.com/.well-known/sid-ca/index.json";

/// A recipient over a fresh store that refreshes from `publication`.
async fn sourced(publication: &Arc<Publication>) -> Recipient {
    Recipient::new(store().await, ClassicalVerdict)
        .with_source(PUBLICATION.parse().unwrap(), publication.clone())
        .unwrap()
}

/// An installation holding no set asks the platform's publication on the
/// first request and accepts under what it published, with the
/// generation's list read apart from the set: a Personal passport is then
/// decided on fresh status. One composed without a publication asks nothing
/// and decides on what it holds alone, and a publication that is not
/// `https` is not taken.
#[tokio::test]
async fn the_platforms_publication_supplies_the_set() {
    let publication = Publication::of(Ok(set(1, PlatformCaState::Active)));
    let alone = recipient().await;
    assert!(matches!(
        accept(&alone, &personal(), &[]).await,
        Err(RecipientError::Platform(PlatformCaError::NotProvisioned))
    ));
    // What it holds decides, with nothing to refresh from.
    alone
        .record_platform_cas(&set(1, PlatformCaState::Active))
        .await
        .unwrap();
    accept(&alone, &personal(), &[]).await.unwrap();
    assert!(matches!(
        Recipient::new(store().await, ClassicalVerdict).with_source(
            "http://platform.sid.example.com/".parse().unwrap(),
            publication.clone()
        ),
        Err(RecipientError::Invalid {
            field: "publication",
            ..
        })
    ));
    assert_eq!(publication.asked.load(Ordering::Relaxed), 0);

    let recipient = sourced(&publication).await;
    let fresh = accept_under(&recipient, &personal(), &[], &StatusPolicy::default())
        .await
        .unwrap();
    assert_eq!(fresh.issuer, StatusEvidence::Fresh);
    assert_eq!(publication.asked.load(Ordering::Relaxed), 1);
    // The held set is current: the next request asks nothing.
    accept(&recipient, &personal(), &[]).await.unwrap();
    assert_eq!(publication.asked.load(Ordering::Relaxed), 1);
}

/// A set the managing service handed over is current, but carries no
/// status: the generation's list is read from the publication on the first
/// request all the same, and the passport is decided on it, fresh. Once the
/// list is held the next request asks nothing. Bug prevented: status read
/// only together with a due set, so an installation given a fresh set never
/// learned of its generation's revocations until the set aged.
#[tokio::test]
async fn status_is_read_although_the_set_is_current() {
    let publication = Publication::of(Ok(set(1, PlatformCaState::Active)));
    let recipient = sourced(&publication).await;
    recipient
        .record_platform_cas(&set(1, PlatformCaState::Active))
        .await
        .unwrap();
    let decided = accept_under(&recipient, &personal(), &[], &StatusPolicy::default())
        .await
        .expect("decided on the list read from the publication");
    assert_eq!(decided.issuer, StatusEvidence::Fresh);
    assert_eq!(publication.asked.load(Ordering::Relaxed), 1);
    accept(&recipient, &personal(), &[]).await.unwrap();
    assert_eq!(publication.asked.load(Ordering::Relaxed), 1);
}

/// A successor of the platform intermediate under the Root: the same name,
/// a key of its own (`[6; 20]`), so nothing the first generation issued
/// verifies under it.
fn successor() -> Vec<u8> {
    recipient_fixture("successor")
}

/// A publication answering a fixed set and, for each generation in turn,
/// the list or failure it is given, counting the lists asked for.
struct PerGeneration {
    set: PlatformCaSet,
    lists: Vec<(u32, Result<Vec<u8>, String>)>,
}

#[async_trait::async_trait]
impl PlatformCaSource for PerGeneration {
    async fn fetch(&self, _endpoint: &url::Url) -> Result<PlatformCaSet, String> {
        Ok(self.set.clone())
    }

    async fn crl(&self, _endpoint: &url::Url, generation: u32) -> Result<Vec<u8>, String> {
        self.lists
            .iter()
            .find(|(g, _)| *g == generation)
            .map(|(_, list)| list.clone())
            .unwrap_or_else(|| Err(format!("no list of generation {generation}")))
    }
}

/// A generation whose list cannot be read does not keep the others' lists
/// from being read: the replaced generation, listed first, fails, and the
/// active one's list is held all the same, so a passport it issued is
/// decided on fresh status. Bug prevented: one failing list endpoint
/// leaving every later generation without status until its list ends.
#[tokio::test]
async fn one_failing_list_does_not_stop_the_others() {
    let now = epoch(SystemTime::now());
    let mut published = set(2, PlatformCaState::VerificationOnly);
    published.generations[0].overlap_end = Some(now + 3_600);
    published.generations.push(PlatformCa {
        generation: 2,
        certificate: successor(),
        state: PlatformCaState::Active,
        overlap_end: None,
    });
    let publication = Arc::new(PerGeneration {
        set: published,
        lists: vec![
            (1, Err("unreachable".into())),
            (2, Ok(recipient_fixture("successor-list"))),
        ],
    });
    let recipient = Recipient::new(store().await, ClassicalVerdict)
        .with_source(PUBLICATION.parse().unwrap(), publication)
        .unwrap();
    let under_successor = recipient_fixture("personal-under-successor");
    let decided = recipient
        .accept_passport(&under_successor, &[], &STRICT, SystemTime::now())
        .await;
    assert!(decided.is_ok(), "{decided:?}");
}

/// A publication answering a fixed set and, for every generation, a fixed
/// list or failure, counting the lists asked for.
struct Scripted {
    set: PlatformCaSet,
    crl: Result<Vec<u8>, String>,
    lists: AtomicUsize,
}

impl Scripted {
    fn of(set: PlatformCaSet, crl: Result<Vec<u8>, String>) -> Arc<Self> {
        Arc::new(Self {
            set,
            crl,
            lists: AtomicUsize::new(0),
        })
    }

    fn lists(&self) -> usize {
        self.lists.load(Ordering::Relaxed)
    }
}

#[async_trait::async_trait]
impl PlatformCaSource for Scripted {
    async fn fetch(&self, _endpoint: &url::Url) -> Result<PlatformCaSet, String> {
        Ok(self.set.clone())
    }

    async fn crl(&self, _endpoint: &url::Url, _generation: u32) -> Result<Vec<u8>, String> {
        self.lists.fetch_add(1, Ordering::Relaxed);
        self.crl.clone()
    }
}

/// A publication that answers, near its end, the same list it holds is asked
/// again after the backoff, not only when the set's answer ends. Bug
/// prevented: a recipient that keeps an ending list until its set is due,
/// and decides nothing under a strict policy once that list has ended
/// although the publication has a newer one.
#[tokio::test]
async fn a_list_near_its_end_is_asked_for_again_after_the_backoff() {
    // A list of the intermediate ending five minutes after the fixtures'
    // start, where the whole test is set.
    let publication = Scripted::of(
        set_at(1, PlatformCaState::Active, start()),
        Ok(recipient_fixture("platform-list-ending")),
    );
    let recipient = Recipient::new(store().await, ClassicalVerdict)
        .with_source(PUBLICATION.parse().unwrap(), publication.clone())
        .unwrap();
    recipient
        .record_platform_cas(&set_at(1, PlatformCaState::Active, start()))
        .await
        .unwrap();
    let now = start();
    let at = |ahead: u64| now + Duration::from_secs(ahead);
    let decide = async |at: SystemTime| {
        recipient
            .accept_passport(&personal(), &[], &STRICT, at)
            .await
    };
    decide(at(0)).await.unwrap();
    assert_eq!(publication.lists(), 1);
    decide(at(10)).await.unwrap();
    assert_eq!(
        publication.lists(),
        1,
        "within the backoff nothing is asked"
    );
    decide(at(31)).await.unwrap();
    assert_eq!(publication.lists(), 2, "after it the list is asked again");
}

/// A pull that holds a newer set and then fails to read a list decides on
/// what it held: a generation the newer set withdrew anchors nothing at
/// once. Bug prevented: a view rebuilt from the anchors before the pull,
/// accepting under a withdrawn generation until the backoff ends.
#[tokio::test]
async fn a_withdrawal_held_before_a_failed_list_read_applies_at_once() {
    let mut newer = set(2, PlatformCaState::Withdrawn);
    newer.generations.push(PlatformCa {
        generation: 2,
        certificate: successor(),
        state: PlatformCaState::Active,
        overlap_end: None,
    });
    let publication = Scripted::of(newer, Err("unreachable".into()));
    let recipient = Recipient::new(store().await, ClassicalVerdict)
        .with_source(PUBLICATION.parse().unwrap(), publication.clone())
        .unwrap();
    // The held set is past its halfway point, with its generation's list.
    let mut aged = set(1, PlatformCaState::Active);
    aged.issued_at = epoch(SystemTime::now()) - 2_000;
    aged.next_update = aged.issued_at + 3_600;
    recipient.record_platform_cas(&aged).await.unwrap();
    recipient
        .record_platform_ca_crl(&aged.generations[0], &platform_list(1, &[]))
        .await
        .unwrap();
    // The withdrawn generation anchors nothing: the path finds no anchor
    // that verifies it (its successor has the same name, another key).
    let decided = accept(&recipient, &personal(), &[]).await;
    assert!(
        matches!(decided, Err(RecipientError::Path(_))),
        "{decided:?}"
    );
    assert_eq!(publication.lists(), 1);
}

/// Halfway through the held set's freshness the publication is asked for a
/// newer set, and the newer set is what is held after it: a withdrawal it
/// states takes the generation out. Bug prevented: a set relied on to its
/// last second while the platform had already withdrawn a generation.
#[tokio::test]
async fn a_set_halfway_through_its_freshness_is_renewed() {
    let publication = Publication::of(Ok(set(2, PlatformCaState::Withdrawn)));
    let recipient = sourced(&publication).await;
    // Issued 2000 s ago and current for an hour: past its halfway point.
    let mut aged = set(1, PlatformCaState::Active);
    aged.issued_at = epoch(SystemTime::now()) - 2_000;
    aged.next_update = aged.issued_at + 3_600;
    recipient.record_platform_cas(&aged).await.unwrap();
    assert!(matches!(
        accept(&recipient, &personal(), &[]).await,
        Err(RecipientError::Path(PathError::NoAnchor))
    ));
    assert_eq!(publication.asked.load(Ordering::Relaxed), 1);
}

/// What the publication states is held only if it states a set: a
/// generation that is no CA certificate is refused whole and nothing is
/// anchored.
#[tokio::test]
async fn a_publication_that_states_no_set_is_not_held() {
    let mut stated = set(1, PlatformCaState::Active);
    stated.generations[0].certificate = vec![0x30, 0x00];
    let publication = Publication::of(Ok(stated));
    let recipient = sourced(&publication).await;
    assert!(matches!(
        accept(&recipient, &personal(), &[]).await,
        Err(RecipientError::Platform(PlatformCaError::NotProvisioned))
    ));
    assert_eq!(publication.asked.load(Ordering::Relaxed), 1);
}

/// Bug prevented: a failing publication asked on every request. After a
/// failure it is left alone for the backoff, and the held answer (none
/// here) decides.
#[tokio::test]
async fn a_failing_publication_is_not_asked_on_every_request() {
    let publication = Publication::of(Err("unreachable".into()));
    let recipient = sourced(&publication).await;
    for _ in 0..3 {
        assert!(matches!(
            accept(&recipient, &personal(), &[]).await,
            Err(RecipientError::Platform(PlatformCaError::NotProvisioned))
        ));
    }
    assert_eq!(publication.asked.load(Ordering::Relaxed), 1);
}

/// The installation's own authority, as a test answers for it: the
/// certificates installed here, and whether its record shows the passport
/// standing.
struct Own {
    installed: Vec<Vec<u8>>,
    stands: bool,
}

#[async_trait::async_trait]
impl OwnIssuer for Own {
    fn organization(&self) -> Uuid {
        source()
    }

    async fn authorities(&self) -> Result<Vec<Vec<u8>>, RecipientError> {
        Ok(self.installed.clone())
    }

    async fn standing(
        &self,
        issuer: &[u8],
        serial: &[u8],
        now: i64,
    ) -> Result<Option<i64>, RecipientError> {
        assert_eq!(issuer, organization_ca());
        assert_eq!(serial, [PASSPORT_SERIAL as u8]);
        if self.stands {
            Ok(Some(now + 3600))
        } else {
            Err(RecipientError::PassportRevoked)
        }
    }
}

/// An organization accepts a passport it issued from its own installed
/// authority and its own record, with nothing else: the store holds no
/// platform set, no list was ever published or fetched, and the strictest
/// policy changes nothing, because none of it is consulted. A passport its
/// record withdrew is refused all the same.
///
/// The own path is chosen by the certificates installed here. A passport
/// whose issuer is not one of them goes the platform's way (and with no
/// platform set is not decided), and one that names the installed
/// authority without that authority's signature is refused.
///
/// Bug prevented: an installation cut off from the platform unable to sign
/// its own people in; a withdrawn own passport passing because its issuer
/// is local; a stranger's certificate accepted as the installation's own.
#[tokio::test]
async fn an_organization_accepts_its_own_passport_offline() {
    let chain = [organization_ca()];
    let with = |installed: Vec<Vec<u8>>, stands: bool| async move {
        Recipient::new(store().await, ClassicalVerdict)
            .with_own_issuer(Arc::new(Own { installed, stands }))
    };
    let own = with(vec![organization_ca()], true).await;
    for policy in [&STRICT, &StatusPolicy::default(), &RELAXED] {
        let accepted = accept_under(&own, &corporate(), &chain, policy)
            .await
            .unwrap();
        assert_eq!(accepted.passport, stated(Some(source())));
        assert_eq!(accepted.issuer, StatusEvidence::Fresh);
        // Nothing above its own authority was relied on.
        assert_eq!(accepted.authorities, None);
    }

    let withdrawn = with(vec![organization_ca()], false).await;
    let refused = accept_under(&withdrawn, &corporate(), &chain, &RELAXED)
        .await
        .unwrap_err();
    assert!(matches!(refused, RecipientError::PassportRevoked));
    assert!(!refused.undecided());

    // The issuer presented is not installed here: the platform's way.
    let elsewhere = with(vec![intermediate()], true).await;
    assert!(matches!(
        accept_under(&elsewhere, &corporate(), &chain, &RELAXED).await,
        Err(RecipientError::Platform(PlatformCaError::NotProvisioned))
    ));

    // Names the installed authority as its issuer, signed by another key.
    let forged = fixture("passport_path/corporate-forged");
    assert!(matches!(
        accept_under(&own, &forged, &chain, &RELAXED).await,
        Err(RecipientError::Path(_))
    ));
}

/// The evidence a kept acceptance rests on bounds it: a day of certificate
/// validity is not reused past the hour its issuer's list is evidence. Bug
/// prevented: a passport accepted once answered from the kept result after
/// the list it rested on ran out.
#[tokio::test]
async fn an_acceptance_is_kept_no_longer_than_its_status() {
    let recipient = recipient().await;
    let chain = [organization_ca()];
    // Set at the fixtures' start, where the source's list is evidence for
    // an hour; the set is issued then too.
    let set = set_at(1, PlatformCaState::Active, start());
    recipient.record_platform_cas(&set).await.unwrap();
    recipient
        .record_platform_ca_crl(&set.generations[0], &platform_list(1, &[]))
        .await
        .unwrap();
    recipient
        .record_issuer_status(
            ContextAllocation::Development,
            source(),
            &organization_ca(),
            &[],
            &recipient_fixture("organization-list-hour"),
            start() + Duration::from_secs(60),
        )
        .await
        .unwrap();
    let at = |later: Duration| {
        let recipient = &recipient;
        let chain = &chain;
        async move {
            recipient
                .accept_passport(
                    &corporate(),
                    chain,
                    &StatusPolicy::default(),
                    start() + Duration::from_secs(120) + later,
                )
                .await
        }
    };
    at(Duration::ZERO).await.unwrap();
    // Two hours on the organization's list is past its time.
    assert!(matches!(
        at(Duration::from_secs(2 * 3600)).await,
        Err(RecipientError::PassportStatusUnavailable)
    ));
}

const SITE: u8 = 5;
const SITE_SERIAL: u32 = 11;
const MOUNT: &str = "https://hosted.sid.example.com/i/0123456789abcdef0123456789abcdef";

fn site() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0c0c)
}

/// The participant certificate of the recipient organization's site, under
/// the platform intermediate.
fn enrolled() -> Vec<u8> {
    fixture("admission/site")
}

/// The site's statement admitting the source organization, signed by the
/// key of `seed`.
fn admission_by(seed: u8) -> Vec<u8> {
    let now = epoch(SystemTime::now());
    let admission = Admission {
        recipient_org: recipient_org(),
        site: site(),
        mount: crate::participant::Mount::parse(MOUNT).unwrap(),
        revision: 4,
        allow_personal_profiles: false,
        allow_foreign_corporate_profiles: true,
        admitted_sources: vec![source()],
        not_before: now - 60,
        not_after: now + 3600,
        certificate: enrolled(),
        chain: vec![],
    };
    let signer: SigningKey = key(seed);
    crate::admission::sealed(&admission.payload(), |input| {
        let signature: p256::ecdsa::Signature = signer.sign(input);
        Ok::<_, std::convert::Infallible>(signature.to_bytes().into())
    })
    .unwrap()
}

/// An enrolled site and its statement are accepted under the held set as
/// the policy says of withdrawals: undecided without the generation's list
/// under the default policy, accepted under it once the list is held or
/// under a policy that asks for none, and refused under every policy once
/// the generation withdrew the site's certificate. A statement another key
/// signed is refused whatever is held. Bug prevented: a site whose
/// enrollment the platform withdrew still naming where people are sent, or
/// a statement taken on the certificate alone without the site's signature.
#[tokio::test]
async fn an_enrolled_site_stands_by_its_generations_list() {
    let recipient = recipient().await;
    let default = StatusPolicy::default();
    let now = SystemTime::now;
    hold(&recipient, 1, PlatformCaState::Active, None)
        .await
        .unwrap();
    let undecided = recipient
        .accept_participant(&enrolled(), &[], &default, now())
        .await
        .unwrap_err();
    assert!(matches!(
        undecided,
        RecipientError::Status(StatusRefusal::Unavailable)
    ));
    assert!(undecided.undecided());
    let offline = recipient
        .accept_participant(&enrolled(), &[], &RELAXED, now())
        .await
        .unwrap();
    assert_eq!(
        offline.participant.organization.into_uuid(),
        recipient_org()
    );
    assert_eq!(offline.participant.site.into_uuid(), site());

    hold(
        &recipient,
        2,
        PlatformCaState::Active,
        Some(platform_list(1, &[])),
    )
    .await
    .unwrap();
    let verified = recipient
        .accept_admission(&admission_by(SITE), &default, now())
        .await
        .unwrap();
    assert!(verified.admission.admits_source(source()));
    assert!(!verified.admission.admits_source(recipient_org()));
    assert_eq!(verified.participant.participant.site.into_uuid(), site());
    let forged = recipient
        .accept_admission(&admission_by(HOLDER), &default, now())
        .await
        .unwrap_err();
    assert!(matches!(
        forged,
        RecipientError::Admission(crate::admission::AdmissionError::Envelope(
            PresentationError::Signature
        ))
    ));
    assert!(!forged.undecided());

    // The generation withdraws the site's certificate.
    hold(
        &recipient,
        3,
        PlatformCaState::Active,
        Some(platform_list(2, &[SITE_SERIAL])),
    )
    .await
    .unwrap();
    for policy in [&STRICT, &default, &RELAXED] {
        let refused = recipient
            .accept_admission(&admission_by(SITE), policy, now())
            .await
            .unwrap_err();
        assert!(matches!(
            refused,
            RecipientError::Status(StatusRefusal::Revoked)
        ));
        assert!(!refused.undecided());
    }

    // What the site stated then is still read, for comparison only, though
    // its certificate was withdrawn since; another key's signature is not.
    let recorded = recipient
        .read_recorded_admission(&admission_by(SITE))
        .await
        .unwrap();
    assert_eq!(recorded.admission.revision, 4);
    assert_eq!(recorded.participant.participant.site.into_uuid(), site());
    let forged = recipient
        .read_recorded_admission(&admission_by(HOLDER))
        .await
        .unwrap_err();
    assert!(matches!(
        forged,
        RecipientError::Admission(crate::admission::AdmissionError::Envelope(
            PresentationError::Signature
        ))
    ));
}
