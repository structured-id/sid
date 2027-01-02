// SPDX-License-Identifier: AGPL-3.0-only
//! An enrolled installation asking about the answer it keeps, over a real
//! store, real certificates and signatures; only the network is a stand-in.

use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use sid_core::models::admitted_disclosure::{
    AdmittedDisclosure, AdmittedValue, FieldEvidence, KeptClaim, UseDecision,
};
use sid_core::models::consent::ClaimType;
use sid_core::models::{
    AuditEntry, ClientCredential, ClientRegistration, ConnectionOwner, EntryHandle,
    MutationContext, OrgId, Origin,
};
use sid_fed::allocation::ContextAllocation;
use sid_fed::claim_freshness::{FreshnessRequest, request_digest};
use sid_fed::recipient::{ClassicalVerdict, OrganizationPublications, PublishedIssuer, Recipient};
use sid_fed::test_support::{
    ISOLATED_FIELD_PURPOSE, ORGANIZATIONS, SITE_KEY, Tree, disclosed, enroll, freshness_result,
    hold_platform, organization_ca, organization_status, site_key, site_public_key,
    source_authority,
};
use sid_plugin::claim_freshness::ClaimFact;
use uuid::Uuid;

use super::*;
use crate::test_support::{administrator, keys, storage, stored_profile};

const MOUNT: &str = "https://b.sid.example.com";
const ISSUER: &str = "https://source.sid.example.com/i/0123456789abcdef0123456789abcdef";
const SCOPE: [u8; 32] = [3; 32];
const SALT: [u8; 32] = [0xa0; 32];

fn source() -> Uuid {
    ORGANIZATIONS[0]
}

fn other_source() -> Uuid {
    ORGANIZATIONS[2]
}

fn audit() -> MutationContext {
    AuditEntry::system("test", "held_freshness").into()
}

/// The issuer's side: what it was asked, the copy that replaces the held one
/// before it answers, how long its answer then travels, and that answer to
/// the question's digest.
struct Issuer<'a> {
    asked: Mutex<Vec<(String, Vec<u8>)>>,
    replaces: Option<(&'a Installed, AdmittedDisclosure)>,
    travels: std::time::Duration,
    answer: Box<dyn Fn([u8; 32]) -> Result<FreshnessAnswer, FreshnessCheckError> + Send + Sync>,
}

impl<'a> Issuer<'a> {
    fn answering(
        answer: impl Fn([u8; 32]) -> Result<FreshnessAnswer, FreshnessCheckError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            asked: Mutex::default(),
            replaces: None,
            travels: std::time::Duration::ZERO,
            answer: Box::new(answer),
        }
    }
}

#[async_trait::async_trait]
impl ClaimFreshnessTransport for Issuer<'_> {
    async fn check(
        &self,
        issuer: &url::Url,
        request: &[u8],
    ) -> Result<FreshnessAnswer, FreshnessCheckError> {
        self.asked
            .lock()
            .unwrap()
            .push((issuer.to_string(), request.to_vec()));
        if let Some((installed, next)) = &self.replaces {
            installed.keep(next).await;
        }
        let answer = (self.answer)(request_digest(request));
        tokio::time::sleep(self.travels).await;
        answer
    }
}

/// What the installations publish of their own authorities, by issuer; one
/// not listed cannot be read.
#[derive(Default)]
struct Publications(Mutex<std::collections::HashMap<String, Vec<Vec<u8>>>>);

impl Publications {
    fn publish(&self, issuer: &str, authorities: Vec<Vec<u8>>) {
        self.0.lock().unwrap().insert(issuer.into(), authorities);
    }
}

#[async_trait::async_trait]
impl OrganizationPublications for Publications {
    async fn issuer_status(
        &self,
        _organization: Uuid,
        _issuer: &[u8],
        _discovered: &[sid_fed::participant::Mount],
    ) -> Result<Option<PublishedIssuer>, String> {
        Ok(None)
    }

    async fn authorities(&self, issuer: &str) -> Result<Vec<Vec<u8>>, String> {
        let published = self.0.lock().unwrap();
        published.get(issuer).cloned().ok_or("down".to_owned())
    }
}

struct Installed {
    storage: Arc<dyn StorageBackend>,
    publications: Arc<Publications>,
    recipient: Arc<Recipient>,
    site: FederationSite,
    profile: ProfileId,
    binding: Uuid,
}

/// An enrolled installation connected to [`ISSUER`], registered for
/// `registered`, that keeps the given name of an identity `held_of` issued.
/// An installation registered for an organization publishes the authority
/// that organization's fixtures issue under.
async fn installed(registered: Option<Uuid>, held_of: Option<Uuid>) -> Installed {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let keys = keys();
    // The organization the participant fixtures certify.
    let organization = OrgId::from_uuid(ORGANIZATIONS[1]).unwrap();
    let mut own = sid_core::models::Organization::implicit_community();
    own.id = organization;
    storage
        .insert_instance_organization(&own, audit())
        .await
        .unwrap();
    let base = sid_authn::issuer::ensure_base_issuer(
        storage.as_ref(),
        keys.as_ref(),
        &url::Url::parse(MOUNT).unwrap(),
        organization,
    )
    .await
    .unwrap();
    sid_authn::instance_secret::load_or_create(
        storage.as_ref(),
        keys.as_ref(),
        sid_core::models::InstanceSecret::FederationSiteKey,
        || Ok::<_, std::convert::Infallible>(site_key(SITE_KEY)),
    )
    .await
    .unwrap();
    let publications = Arc::new(Publications::default());
    if let Some(source) = registered {
        publications.publish(ISSUER, vec![organization_ca(source)]);
    }
    let recipient = Arc::new(
        Recipient::new(storage.clone(), ClassicalVerdict)
            .with_isolated_field_purpose(ISOLATED_FIELD_PURPOSE)
            .with_organization_publications(publications.clone()),
    );
    hold_platform(recipient.as_ref(), 1, &[]).await;
    for source in [source(), other_source()] {
        recipient
            .record_issuer_status(
                ContextAllocation::Development,
                source,
                &organization_ca(source),
                &[],
                &organization_status(source, 1, &[]),
                SystemTime::now(),
            )
            .await
            .unwrap();
    }
    let site = FederationSite::new(storage.clone(), keys, recipient.clone(), organization);
    let admin = administrator(stored_profile(storage.as_ref(), "admin").await);
    let certificate = enroll(
        organization.into_uuid(),
        Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0c0c),
        &site_public_key(SITE_KEY),
        &[base.canonical_url.as_str()],
    );
    site.hold(&admin, certificate, vec![]).await.unwrap();

    let now = Timestamp::from_microsecond(Timestamp::now().as_microsecond()).unwrap();
    let handle = EntryHandle::generate();
    let connection = EntryConnection {
        handle,
        owner: ConnectionOwner::Administration,
        name: "Source".into(),
        issuer: ISSUER.into(),
        source: registered.map(|source| OrgId::from_uuid(source).unwrap()),
        recipient_issuer: base.id,
        callback: format!("{MOUNT}/auth/federation/{handle}/callback"),
        use_return: None,
        client_id: "b-client".into(),
        client_registration: ClientRegistration::FederationSite,
        credential: ClientCredential::SecretBasic(sid_keys::EncryptedField {
            ciphertext: vec![5; 48],
            nonce: [5; 12],
            key_version: 1,
            context: "test".into(),
        }),
        enabled: true,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    storage
        .create_entry_connection(&connection, audit())
        .await
        .unwrap();
    let binding = Uuid::now_v7();
    let origin = Origin::of(
        held_of.map(|source| OrgId::from_uuid(source).unwrap()),
        organization,
    )
    .unwrap();
    let profile = crate::federated_record::record_of(
        storage.as_ref(),
        ISSUER,
        binding,
        origin,
        crate::federated_record::Creation::Authorized,
        audit(),
    )
    .await
    .unwrap()
    .profile
    .id;
    let installed = Installed {
        storage,
        publications,
        recipient,
        site,
        profile,
        binding,
    };
    installed.keep(&installed.copy(held_of, 1, "Alice")).await;
    installed
}

fn claims() -> Vec<ClaimRequest> {
    vec![ClaimRequest::optional("given_name", ClaimType::Data)]
}

impl Installed {
    /// The whole answer of `revision`: the given name `name` alone.
    fn copy(&self, source: Option<Uuid>, revision: u64, name: &str) -> AdmittedDisclosure {
        let leaf = sid_crypto::profile_tree::field_leaf("v1", "given_name", &SALT, name.as_bytes());
        let tree = Tree::new(&[leaf, [9; 32]]);
        let opening = disclosed(&tree, "v1", name, &SALT, 0, &leaf);
        AdmittedDisclosure {
            local_reference: self.profile,
            revision,
            complete: true,
            root: tree.root(),
            assurance: 1,
            values: vec![AdmittedValue {
                schema_version: "v1".into(),
                name: "given_name".into(),
                value: Some(name.into()),
                verification: None,
                evidence: FieldEvidence {
                    disclosed: Some(serde_json::to_vec(&opening).unwrap()),
                    ..FieldEvidence::default()
                },
            }],
            decisions: vec![UseDecision {
                scope: SCOPE,
                whole_for: Some(vec![KeptClaim {
                    name: "given_name".into(),
                    attestation: false,
                    requires_verification: false,
                }]),
                answered: vec![],
                declined: vec![],
            }],
            source: source.map(source_authority),
        }
    }

    /// Register one more connection, to `issuer` of `source`, publishing the
    /// authority the fixtures of `source` issue under.
    async fn connect(&self, issuer: &str, source: Option<Uuid>) {
        if let Some(source) = source {
            self.publications
                .publish(issuer, vec![organization_ca(source)]);
        }
        let first = self.connection(ISSUER).await;
        let added = EntryConnection {
            handle: EntryHandle::generate(),
            issuer: issuer.into(),
            source: source.map(|source| OrgId::from_uuid(source).unwrap()),
            ..first
        };
        self.storage
            .create_entry_connection(&added, audit())
            .await
            .unwrap();
    }

    /// The connection to `issuer`.
    async fn connection(&self, issuer: &str) -> EntryConnection {
        self.storage
            .list_entry_connections()
            .await
            .unwrap()
            .into_iter()
            .find(|connection| connection.issuer == issuer)
            .unwrap()
    }

    /// Whether a new entry of the identity's session through the connection
    /// to `issuer` offers the kept copy.
    async fn offers(&self, issuer: &str) -> bool {
        let session = sid_core::models::Session::new(
            self.profile,
            None,
            Timestamp::now() + jiff::SignedDuration::from_hours(1),
        );
        crate::federated_admission::held_offer(
            self.storage.as_ref(),
            self.recipient.as_ref(),
            &self.connection(issuer).await,
            Some(&session),
            Some(SCOPE),
        )
        .await
        .unwrap()
        .is_some()
    }

    /// Turn off the connection to `issuer`.
    async fn turn_off(&self, issuer: &str) {
        let changed = EntryConnection {
            enabled: false,
            ..self.connection(issuer).await
        };
        assert!(
            self.storage
                .update_entry_connection(&changed, audit())
                .await
                .unwrap()
        );
    }

    async fn kept(&self) -> Option<AdmittedDisclosure> {
        self.storage
            .admitted_disclosure(self.profile)
            .await
            .unwrap()
    }

    async fn keep(&self, next: &AdmittedDisclosure) {
        let held = self.kept().await;
        assert!(
            self.storage
                .set_admitted_disclosure(next, held.as_ref(), audit())
                .await
                .unwrap()
        );
    }

    async fn check(&self, issuer: &Issuer<'_>) -> Result<CopyFreshness, HeldFreshnessError> {
        self.check_as(issuer, SCOPE).await.map(|result| result.copy)
    }

    async fn check_as(
        &self,
        issuer: &Issuer<'_>,
        scope: [u8; 32],
    ) -> Result<FreshnessResult, HeldFreshnessError> {
        HeldFreshness {
            storage: self.storage.as_ref(),
            site: &self.site,
            identities: self.recipient.as_ref(),
            transport: issuer,
        }
        .check(self.profile, scope, &claims())
        .await
    }
}

/// That the given name stands, or not, said without a signature.
fn direct(current: bool) -> Result<FreshnessAnswer, FreshnessCheckError> {
    Ok(FreshnessAnswer::Facts(vec![ClaimFact {
        name: "given_name".into(),
        value_current: Some(current),
        confirmation_current: None,
    }]))
}

fn told(current: bool) -> CopyFreshness {
    CopyFreshness::Facts(vec![FactFreshness {
        name: "given_name".into(),
        value: Some(current),
        confirmation: None,
    }])
}

/// The answer about `source`'s fields to the question `request`, signed by
/// the field signer of `signer`.
fn signed(
    request: [u8; 32],
    source: Uuid,
    signer: Uuid,
    current: bool,
) -> Result<FreshnessAnswer, FreshnessCheckError> {
    let (statement, certificate, chain) = freshness_result(
        &FreshnessResult {
            source: FieldSource::Organization(source),
            request,
            checked_at: unix_second(SystemTime::now()).unwrap(),
            copy: told(current),
        },
        FieldSource::Organization(signer),
    );
    Ok(FreshnessAnswer::Signed(SignedFreshness {
        statement,
        signer: std::iter::once(certificate).chain(chain).collect(),
        source_site: vec![],
    }))
}

// The three ways to a source: the platform answers for a Personal Profile,
// an organization's installation for its own Corporate Profile, and through
// the platform that organization's signed answer. Each question is the
// site's own, about its client, Binding and copy, new each time, and what is
// kept does not change. Bug prevented: a check that works on one route only,
// or that marks the kept copy.
#[tokio::test]
async fn the_source_answers_on_each_route() {
    for (registered, held_of) in [
        (None, None),
        (Some(source()), Some(source())),
        (None, Some(source())),
    ] {
        let i = installed(registered, held_of).await;
        let kept = i.kept().await;
        let relayed = registered.is_none() && held_of.is_some();
        for current in [true, false] {
            let issuer = Issuer::answering(move |request| {
                if relayed {
                    signed(request, source(), source(), current)
                } else {
                    direct(current)
                }
            });
            assert_eq!(i.check(&issuer).await.unwrap(), told(current));
            i.check(&issuer).await.unwrap();
            let asked = issuer.asked.lock().unwrap().clone();
            let mut questions: Vec<FreshnessRequest> = Vec::new();
            for (address, jws) in &asked {
                assert_eq!(address, ISSUER);
                let verified = i
                    .recipient
                    .accept_freshness_request(
                        jws,
                        &sid_core::models::StatusPolicy::default(),
                        SystemTime::now(),
                    )
                    .await
                    .unwrap();
                questions.push(verified.request);
            }
            assert_eq!(questions[0].issuer, ISSUER);
            assert_eq!(questions[0].client_id, "b-client");
            assert_eq!(questions[0].binding, i.binding);
            assert_eq!(questions[0].source, held_of.map(source_authority));
            assert_ne!(questions[0].nonce, questions[1].nonce);
            assert_ne!(questions[0].held_disclosure, questions[1].held_disclosure);
        }
        assert_eq!(i.kept().await, kept);
    }
}

// The question goes to the source whichever route the identity first came
// over: to its own installation while that is connected, else through the
// platform, whose answer must then be the source's signed one. Bug
// prevented: a copy whose freshness could be asked only over the route of
// the first sign-in, and never again once that connection was turned off.
#[tokio::test]
async fn the_source_is_asked_whatever_the_first_route() {
    const OTHER: &str = "https://other.sid.example.com/i/0123456789abcdef0123456789abcdef";
    for (first, second) in [(None, Some(source())), (Some(source()), None)] {
        let i = installed(first, Some(source())).await;
        i.connect(OTHER, second).await;
        let (own, platform) = if first.is_some() {
            (ISSUER, OTHER)
        } else {
            (OTHER, ISSUER)
        };
        // A new entry offers the copy over either route to its source.
        assert!(i.offers(own).await);
        assert!(i.offers(platform).await);

        let issuer = Issuer::answering(|_| direct(true));
        assert_eq!(i.check(&issuer).await.unwrap(), told(true));
        assert_eq!(issuer.asked.lock().unwrap()[0].0, own);

        i.turn_off(own).await;
        let relay = Issuer::answering(|request| signed(request, source(), source(), false));
        assert_eq!(i.check(&relay).await.unwrap(), told(false));
        assert_eq!(relay.asked.lock().unwrap()[0].0, platform);
        let unsigned = i.check(&Issuer::answering(|_| direct(true))).await;
        assert!(
            matches!(unsigned, Err(HeldFreshnessError::NotTheSource)),
            "{unsigned:?}"
        );
    }
}

// Of two installations issuing for one organization, only the one whose
// authority issued the copy is asked about it or offered it, though the
// sibling was connected first and though the issuing one has rotated its
// authority since. With the issuing one gone, or its publication
// unreadable, the platform finds it; with no platform either, the sibling
// is still not asked. Bug prevented: a copy issued at one installation
// revealed to, or judged by, another of the same organization.
#[tokio::test]
async fn a_sibling_installation_never_stands_for_the_issuing_one() {
    const ISSUING: &str = "https://issuing.sid.example.com/i/0123456789abcdef0123456789abcdef";
    const PLATFORM: &str = "https://central.sid.example.com/i/0123456789abcdef0123456789abcdef";
    let sibling = ISSUER;
    let rotated = || vec![vec![0x30, 0x02], organization_ca(source())];
    let connected = async || {
        let i = installed(Some(source()), Some(source())).await;
        i.publications.publish(sibling, vec![vec![0x30, 0x01]]);
        i.connect(ISSUING, Some(source())).await;
        i.publications.publish(ISSUING, rotated());
        i
    };

    let i = connected().await;
    assert!(i.offers(ISSUING).await);
    assert!(!i.offers(sibling).await);
    let issuer = Issuer::answering(|_| direct(true));
    assert_eq!(i.check(&issuer).await.unwrap(), told(true));
    assert_eq!(issuer.asked.lock().unwrap()[0].0, ISSUING);

    i.turn_off(ISSUING).await;
    let nobody = Issuer::answering(|_| direct(true));
    let refused = i.check(&nobody).await;
    assert!(
        matches!(refused, Err(HeldFreshnessError::NotConnected)),
        "{refused:?}"
    );
    assert!(nobody.asked.lock().unwrap().is_empty());
    i.connect(PLATFORM, None).await;
    let relay = Issuer::answering(|request| signed(request, source(), source(), true));
    assert_eq!(i.check(&relay).await.unwrap(), told(true));
    assert_eq!(relay.asked.lock().unwrap()[0].0, PLATFORM);

    // Unreadable: not established, so an ordinary delivery and no question
    // there; asking again later may be answered.
    let i = connected().await;
    i.publications.0.lock().unwrap().remove(ISSUING);
    assert!(!i.offers(ISSUING).await);
    let undecided = i.check(&nobody).await.unwrap_err();
    assert!(undecided.undecided(), "{undecided:?}");
    assert!(nobody.asked.lock().unwrap().is_empty());
}

// A copy is made known only towards its source: another organization's
// installation, or an organization's for a Personal Profile, is neither
// asked about it nor offered it on a new entry, while the source's own
// installation and the platform are, whichever delivered it. Bug
// prevented: what one organization vouched for revealed to another.
#[tokio::test]
async fn a_copy_is_made_known_only_towards_its_source() {
    const OTHER: &str = "https://other.sid.example.com/i/0123456789abcdef0123456789abcdef";
    for (held_of, stranger) in [(Some(source()), other_source()), (None, source())] {
        let i = installed(held_of, held_of).await;
        i.connect(OTHER, Some(stranger)).await;
        assert!(i.offers(ISSUER).await);
        assert!(!i.offers(OTHER).await);

        i.turn_off(ISSUER).await;
        let nobody = Issuer::answering(|_| direct(true));
        let refused = i.check(&nobody).await;
        assert!(
            matches!(refused, Err(HeldFreshnessError::NotConnected)),
            "{refused:?}"
        );
        assert!(nobody.asked.lock().unwrap().is_empty());
    }
}

// Whoever is asked answers unsigned for its own fields alone: the platform
// is not believed for a Corporate Profile, and a signed answer must be the
// source's, by its own signer, to this very question. Bug prevented: a
// relay answering from its own copy, or another tenant's answer applied
// here.
#[tokio::test]
async fn only_the_source_is_believed() {
    let i = installed(None, Some(source())).await;
    for answer in [direct(true), Ok(FreshnessAnswer::NotTheApprovedCopy)] {
        let answer = answer.unwrap();
        let issuer = Issuer::answering(move |_| Ok(answer.clone()));
        let refused = i.check(&issuer).await;
        assert!(
            matches!(refused, Err(HeldFreshnessError::NotTheSource)),
            "{refused:?}"
        );
    }
    let foreign = i
        .check(&Issuer::answering(|request| {
            signed(request, source(), other_source(), true)
        }))
        .await;
    assert!(
        matches!(foreign, Err(HeldFreshnessError::Source(_))),
        "{foreign:?}"
    );
    for (answer, about) in [
        (
            Issuer::answering(|request| signed(request, other_source(), other_source(), true)),
            "source",
        ),
        (
            Issuer::answering(|_| signed([1; 32], source(), source(), true)),
            "request",
        ),
    ] {
        let refused = i.check(&answer).await;
        assert!(
            matches!(
                refused,
                Err(HeldFreshnessError::Answer(FreshnessError::OtherQuestion(what))) if what == about
            ),
            "{refused:?}"
        );
    }
}

// An answer that arrives after the copy was replaced is not applied to the
// replacement, which can be asked about at once. Bug prevented: a late
// "stale" about the previous name read as one about the new name.
#[tokio::test]
async fn a_late_answer_says_nothing_of_the_replacement() {
    let i = installed(Some(source()), Some(source())).await;
    let mut late = Issuer::answering(|_| direct(false));
    late.replaces = Some((&i, i.copy(Some(source()), 2, "Alicia")));
    let refused = i.check(&late).await.unwrap_err();
    assert!(
        matches!(
            refused,
            HeldFreshnessError::Answer(FreshnessError::CopyReplaced)
        ),
        "{refused:?}"
    );
    assert!(refused.undecided());
    assert_eq!(
        i.check(&Issuer::answering(|_| direct(true))).await.unwrap(),
        told(true)
    );
}

// An answer about the same copy that was long on its way says when the source
// checked, not when it arrived: an application that needs evidence as recent
// as the arrival does not have it, and gets it by asking again. Bug
// prevented: a delayed "current" passing for a check made just now.
#[tokio::test]
async fn a_delayed_answer_is_no_more_recent_than_its_check() {
    for registered in [Some(source()), None] {
        let i = installed(registered, Some(source())).await;
        let issuer = |travels| {
            let mut issuer = Issuer::answering(move |request| {
                if registered.is_some() {
                    direct(true)
                } else {
                    signed(request, source(), source(), true)
                }
            });
            issuer.travels = travels;
            issuer
        };
        // Longer than the second the time of a check is stated in.
        let delayed = issuer(std::time::Duration::from_millis(1100));
        let told_late = i.check_as(&delayed, SCOPE).await.unwrap();
        let needed = unix_second(SystemTime::now()).unwrap();
        assert_eq!(told_late.copy, told(true));
        assert!(told_late.checked_at < needed, "{told_late:?}");

        let again = i
            .check_as(&issuer(std::time::Duration::ZERO), SCOPE)
            .await
            .unwrap();
        assert_eq!(again.copy, told_late.copy);
        assert!(again.checked_at >= needed, "{again:?}");
    }
}

// Without an answer nothing is known: a lost one may be asked for again, a
// refusal is final, and a use that holds nothing, or a connection turned
// off, asks nobody. Bug prevented: an unreachable or refusing issuer read as
// "current", or the other uses' answer revealed by asking.
#[tokio::test]
async fn no_answer_leaves_the_copy_unknown() {
    let i = installed(None, None).await;
    let lost = Issuer::answering(|_| Err(FreshnessCheckError::Unavailable("lost".into())));
    assert!(i.check(&lost).await.unwrap_err().undecided());
    assert_eq!(
        i.check(&Issuer::answering(|_| direct(true))).await.unwrap(),
        told(true)
    );
    let refusing = Issuer::answering(|_| Err(FreshnessCheckError::Refused("withdrawn".into())));
    assert!(!i.check(&refusing).await.unwrap_err().undecided());

    let nobody = Issuer::answering(|_| direct(true));
    let another_use = i.check_as(&nobody, [4; 32]).await;
    assert!(
        matches!(another_use, Err(HeldFreshnessError::NothingHeld)),
        "{another_use:?}"
    );
    i.turn_off(ISSUER).await;
    let disconnected = i.check(&nobody).await;
    assert!(
        matches!(disconnected, Err(HeldFreshnessError::NotConnected)),
        "{disconnected:?}"
    );
    assert!(nobody.asked.lock().unwrap().is_empty());
}
