// SPDX-License-Identifier: AGPL-3.0-only
//! The site over a real store and real certificates: the development
//! platform of `sid_fed::test_support` enrolls it, and the classical
//! recipient verifies what the site holds and signs.

use sid_core::models::{
    ClaimSharing, LoginSettings, OfflineLimits, StatusPolicy, StatusRequirement,
};
use sid_fed::participant::key_of_record;
use sid_fed::recipient::{ClassicalVerdict, Recipient};
use sid_fed::test_support::{PARTICIPANT_SERIAL, enroll, hold_platform};
use uuid::Uuid;

use super::*;
use crate::test_support::{administrator, keys, storage, stored_profile};

const ISSUER: &str = "https://b.sid.example.com";

/// An installation serving its organization under [`ISSUER`], holding the
/// platform set.
pub(crate) struct Installed {
    pub(crate) storage: Arc<dyn StorageBackend>,
    /// What the store's changes recorded.
    audit: sid_storage::sqlite::SqliteAuditLog,
    pub(crate) recipient: Arc<Recipient>,
    pub(crate) site: FederationSite,
    pub(crate) organization: OrgId,
    admin: Caller,
    /// The address the installation is entered at: its issuer's exact URL.
    pub(crate) mount: String,
}

pub(crate) async fn installed() -> Installed {
    let backend = storage().await;
    let audit = sid_storage::sqlite::SqliteAuditLog::new(backend.pool().clone());
    let storage: Arc<dyn StorageBackend> = backend;
    let keys = keys();
    // The organization and site key the participant fixtures certify.
    let mut fixed = sid_core::models::Organization::implicit_community();
    fixed.id = OrgId::from_uuid(sid_fed::test_support::ORGANIZATIONS[1]).unwrap();
    storage
        .insert_instance_organization(
            &fixed,
            AuditEntry::system("organization.created", "test").into(),
        )
        .await
        .unwrap();
    sid_authn::instance_secret::load_or_create(
        storage.as_ref(),
        keys.as_ref(),
        sid_core::models::InstanceSecret::FederationSiteKey,
        || {
            Ok::<_, std::convert::Infallible>(sid_fed::test_support::site_key(
                sid_fed::test_support::SITE_KEY,
            ))
        },
    )
    .await
    .unwrap();
    let organization = sid_authn::instance_org::ensure(storage.as_ref())
        .await
        .unwrap();
    // The base issuer at `ISSUER` itself: the fixed address the participant
    // fixtures are entered at.
    let issuer = sid_authn::issuer::ensure_base_issuer(
        storage.as_ref(),
        keys.as_ref(),
        &url::Url::parse(ISSUER).unwrap(),
        organization.id,
    )
    .await
    .unwrap();
    let recipient = Arc::new(Recipient::new(storage.clone(), ClassicalVerdict));
    hold_platform(recipient.as_ref(), 1, &[]).await;
    let admin = administrator(stored_profile(storage.as_ref(), "admin").await);
    Installed {
        site: FederationSite::new(storage.clone(), keys, recipient.clone(), organization.id),
        storage,
        audit,
        recipient,
        organization: organization.id,
        admin,
        mount: issuer.canonical_url,
    }
}

impl Installed {
    /// The platform's certificate for this site's key at `mounts`, for the
    /// organization `organization`.
    async fn certificate(&self, organization: Uuid, mounts: &[&str]) -> Vec<u8> {
        let request = self.site.enrollment_request(&self.admin).await.unwrap();
        enroll(organization, site_id(), &request.public_key, mounts)
    }

    /// Enroll the installation at its mount.
    pub(crate) async fn enrolled(&self) {
        let certificate = self
            .certificate(self.organization.into_uuid(), &[self.mount.as_str()])
            .await;
        self.site
            .hold(&self.admin, certificate, vec![])
            .await
            .unwrap();
    }
}

pub(crate) fn site_id() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0c0c)
}

// The request names the site's key, the record that publishes exactly that
// key and the address the installation is entered at, and asking again
// names the same key. The certificate the platform issues for it is held
// and read back as the site; holding it again changes nothing. Bug
// prevented: a second request drawing a new key under a certificate
// already issued for the first, or a site that cannot be enrolled because
// its request and the platform disagree on its address.
#[tokio::test]
async fn a_site_is_enrolled_with_the_key_it_asked_for() {
    let i = installed().await;
    assert!(i.site.enrolled(&i.admin).await.unwrap().is_none());
    let request = i.site.enrollment_request(&i.admin).await.unwrap();
    assert_eq!(
        key_of_record(&request.key_record).as_deref(),
        Some(request.public_key.as_slice())
    );
    assert_eq!(request.mounts, [Mount::parse(&i.mount).unwrap()]);
    assert_eq!(i.site.enrollment_request(&i.admin).await.unwrap(), request);

    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    let enrolled = i
        .site
        .hold(&i.admin, certificate.clone(), vec![])
        .await
        .unwrap();
    assert_eq!(enrolled.organization, i.organization);
    assert_eq!(enrolled.site.into_uuid(), site_id());
    assert_eq!(enrolled.mounts, request.mounts);
    assert_eq!(
        i.site.enrolled(&i.admin).await.unwrap(),
        Some(enrolled.clone())
    );
    assert_eq!(
        i.site.hold(&i.admin, certificate, vec![]).await.unwrap(),
        enrolled
    );
}

// The enrolled site signs an entry's disclosure request with its enrolled
// key: the issuer verifies it against the participant certificate it
// admitted, reads the exact claim requests in name order, and the statement
// belongs to that entry alone. A site not enrolled signs nothing. Bug
// prevented: requirements an issuer could not attribute to the site, or a
// site signing with a key no platform certified.
#[tokio::test]
async fn an_enrolled_site_signs_its_entry_disclosure_request() {
    use sid_core::models::consent::{ClaimRequest, ClaimType};
    use sid_fed::disclosure_request::{ClaimLevel, EntryContext, verify_disclosure_request};
    let i = installed().await;
    let claims = vec![
        ClaimRequest::optional("phone_number", ClaimType::Data),
        ClaimRequest::required("given_name", ClaimType::Data),
    ];
    let deadline = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(600);
    let invitation = sid_core::models::InviteId::generate();
    let entry = sid_authn::federated_entry::SignedEntry::<sid_fed::held_disclosure::HeldAnswer> {
        issuer: "https://central.sid.example.com",
        client_id: "b-installation",
        redirect_uri: "https://b.sid.example.com/auth/federation/callback",
        nonce: "n-1",
        state: "s-1",
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        not_after: deadline,
        claims: &claims,
        held_answer: None,
        invitation: Some(invitation),
    };
    assert!(!i.site.is_enrolled().await.unwrap());
    assert!(matches!(
        i.site.sign_disclosure_request(&entry).await,
        Err(FederationSiteError::NotEnrolled)
    ));

    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    let participant = i
        .site
        .hold(&i.admin, certificate.clone(), vec![])
        .await
        .unwrap();
    assert!(i.site.is_enrolled().await.unwrap());
    let signed = i.site.sign_disclosure_request(&entry).await.unwrap();
    // No held answer offered, no condition kept with the entry.
    assert_eq!(signed.condition, None);
    let jws = signed.statement;
    let context = EntryContext {
        issuer: entry.issuer,
        client_id: entry.client_id,
        redirect_uri: entry.redirect_uri,
        nonce: entry.nonce,
        state: entry.state,
        code_challenge: entry.code_challenge,
    };
    let verified = verify_disclosure_request(
        &jws,
        &certificate,
        &participant,
        &context,
        SystemTime::now(),
    )
    .unwrap();
    assert_eq!(verified.organization, i.organization.into_uuid());
    assert_eq!(verified.site, site_id());
    assert_eq!(verified.not_after, deadline.as_second());
    assert_eq!(
        verified.invitation,
        Some(invitation.into_uuid()),
        "the invitation the visitor arrived with"
    );
    let asked: Vec<(&str, ClaimLevel)> = verified
        .claims
        .iter()
        .map(|c| (c.name.as_str(), c.level))
        .collect();
    assert_eq!(
        asked,
        [
            ("given_name", ClaimLevel::Required),
            ("phone_number", ClaimLevel::Optional)
        ]
    );
    assert!(
        verify_disclosure_request(
            &jws,
            &certificate,
            &participant,
            &EntryContext {
                nonce: "another",
                ..context
            },
            SystemTime::now(),
        )
        .is_err()
    );
    assert_eq!(
        verified.held_disclosure, None,
        "no offer without a held answer"
    );

    // A held answer without the given name the request requires: no offer,
    // the delivery is ordinary, since its reference could only be refused.
    let empty = sid_fed::held_disclosure::HeldAnswer {
        source: None,
        binding: uuid::Uuid::now_v7(),
        revision: 1,
        complete: false,
        root: [7; 32],
        answered: Vec::new(),
        declined: Vec::new(),
        disclosed_fields: serde_json::Map::new(),
        attestations: serde_json::Map::new(),
        confirmations: serde_json::Map::new(),
    };
    let unusable = i
        .site
        .sign_disclosure_request(&sid_authn::federated_entry::SignedEntry {
            held_answer: Some(&empty),
            ..entry
        })
        .await
        .unwrap();
    assert_eq!(unusable.condition, None, "no offer that cannot answer");

    // A held answer holding the required given name, proven at its root:
    // the signed request carries its condition, the digest of exactly that
    // answer in this request for this recipient, and the entry keeps the
    // signed payload. Bug prevented: an offer that never reaches the issuer,
    // or one bound to another request or recipient.
    let salt = [0xa0; 32];
    let mut leaves = [[0u8; 32]; 16];
    leaves[0] = sid_crypto::profile_tree::field_leaf("v1", "given_name", &salt, b"Ann");
    for (index, leaf) in leaves.iter_mut().enumerate().skip(1) {
        *leaf = [u8::try_from(index).unwrap(); 32];
    }
    let tree = sid_fed::test_support::Tree::new(&leaves);
    let mut disclosed_fields = serde_json::Map::new();
    disclosed_fields.insert(
        "given_name".into(),
        sid_fed::test_support::disclosed(&tree, "v1", "Ann", &salt, 0, &leaves[0]),
    );
    let held = sid_fed::held_disclosure::HeldAnswer {
        root: tree.root(),
        disclosed_fields,
        ..empty
    };
    let offering = sid_authn::federated_entry::SignedEntry {
        held_answer: Some(&held),
        ..entry
    };
    let signed = i.site.sign_disclosure_request(&offering).await.unwrap();
    assert!(signed.condition.is_some(), "the entry keeps the offer");
    let offered = verify_disclosure_request(
        &signed.statement,
        &certificate,
        &participant,
        &context,
        SystemTime::now(),
    )
    .unwrap();
    let condition = offered.held_disclosure.expect("the condition is signed");
    let unsigned = sid_fed::disclosure_request::DisclosureRequest {
        held_disclosure: None,
        ..offered.clone()
    };
    assert_eq!(
        held.condition(&sid_fed::held_disclosure::ConditionContext {
            request: &unsigned,
            recipient: i.organization.into_uuid(),
        }),
        Some(condition),
        "the digest of that answer, in this request, for this recipient"
    );
}

// At the issuer of a direct entry, a client registered from B's site
// admission is served only with B's own signed request for exactly that
// request: the request without one, signed for another state, carrying a
// duplicate member, or carried by a client that is no site is refused, and
// the signed request reads back exactly. Bug prevented: a browser dropping
// or swapping B's requirements at the source, or an ordinary client
// smuggling in a site's statement.
#[tokio::test]
async fn a_direct_entry_is_served_only_with_its_sites_signed_request() {
    use crate::oauth::authorization::site_disclosure_request;
    use sid_core::models::consent::{ClaimRequest, ClaimType};
    use sid_fed::disclosure_request::ClaimLevel;
    let i = installed().await;
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site.hold(&i.admin, certificate, vec![]).await.unwrap();
    let mount = Mount::parse(&i.mount).unwrap();
    let admission = i.site.admission(&i.admin, &mount).await.unwrap();
    // The source's issuer the entry is sent to.
    let issuer = sid_authn::issuer::ensure_local_issuer(
        i.storage.as_ref(),
        keys().as_ref(),
        &url::Url::parse(ISSUER).unwrap(),
        i.organization,
    )
    .await
    .unwrap();
    let mut client = crate::test_support::web_client();
    client.participant_admission = Some(admission);
    let request = sid_authn::oauth2::ValidatedAuthorizeRequest {
        client_id: client.client_id.clone(),
        redirect_uri: format!("{}/auth/federation/callback", i.mount),
        scopes: vec!["openid".into()],
        state: Some("s-1".into()),
        code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
        nonce: Some("n-1".into()),
    };
    let claims = vec![ClaimRequest::required("given_name", ClaimType::Data)];
    let signed = |state: &str| {
        let site = &i.site;
        let (issuer, request, claims, state) = (&issuer, &request, &claims, state.to_owned());
        async move {
            let jws = site
                .sign_disclosure_request(&sid_authn::federated_entry::SignedEntry {
                    issuer: &issuer.canonical_url,
                    client_id: &request.client_id,
                    redirect_uri: &request.redirect_uri,
                    nonce: request.nonce.as_deref().unwrap(),
                    state: &state,
                    code_challenge: request.code_challenge.as_deref().unwrap(),
                    not_after: jiff::Timestamp::now() + jiff::SignedDuration::from_secs(300),
                    claims,
                    held_answer: None,
                    invitation: None,
                })
                .await
                .unwrap()
                .statement;
            let statement: serde_json::Value = serde_json::from_slice(&jws).unwrap();
            serde_json::json!({
                "id_token": {
                    sid_core::models::claim_mapping::PRESENTATION_CLAIM: {
                        "essential": true,
                        "sid_disclosure": statement,
                    }
                }
            })
            .to_string()
        }
    };
    let refused = |result: Result<_, sid_authn::oauth2::AuthorizeError>| {
        assert!(
            matches!(
                result,
                Err(sid_authn::oauth2::AuthorizeError::DisclosureRequest)
            ),
            "{result:?}"
        );
    };

    let exact = signed("s-1").await;
    let read = site_disclosure_request(&issuer, &client, &request, Some(&exact))
        .unwrap()
        .expect("the site's request")
        .claims;
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].name, "given_name");
    assert_eq!(read[0].level, ClaimLevel::Required);

    refused(site_disclosure_request(&issuer, &client, &request, None));
    let elsewhere = signed("s-2").await;
    refused(site_disclosure_request(
        &issuer,
        &client,
        &request,
        Some(&elsewhere),
    ));
    let doubled = exact.replacen(
        "\"sid_disclosure\":",
        "\"sid_disclosure\":{},\"sid_disclosure\":",
        1,
    );
    refused(site_disclosure_request(
        &issuer,
        &client,
        &request,
        Some(&doubled),
    ));
    let mut ordinary = client.clone();
    ordinary.participant_admission = None;
    refused(site_disclosure_request(
        &issuer,
        &ordinary,
        &request,
        Some(&exact),
    ));
    assert!(
        site_disclosure_request(&issuer, &ordinary, &request, None)
            .unwrap()
            .is_none()
    );
}

/// What one proof was asked to disclose: none for identity alone, else the
/// presented and the whole approved claims with their values.
type Asked = Option<(Vec<(String, String)>, Vec<(String, String)>)>;

/// The revision and sealed form of the approved disclosure a proof was
/// given; none before any.
type Given = Option<(u64, Vec<u8>)>;

/// Records what each proof was asked to disclose and the revision of the
/// approved disclosure it was given, and reviews and seals over the
/// Profile's own values, whose rendering is the version reference.
struct RecordedPresentations {
    asked: std::sync::Mutex<Vec<Asked>>,
    approved: std::sync::Mutex<Vec<Given>>,
    /// The claims each proof was told the holder declined.
    declined: std::sync::Mutex<Vec<Vec<String>>>,
    /// The claims each proof's site request named.
    requested: std::sync::Mutex<Vec<Vec<String>>>,
    /// The openings each proof was given by the holder's client, by name
    /// and value.
    opened: std::sync::Mutex<Vec<Vec<(String, String)>>>,
    /// The confirmations without value each proof was given, by name, and
    /// the claims it was told are verified.
    attested: std::sync::Mutex<Vec<(Vec<String>, Vec<String>)>>,
    /// The claims whose value this owner holds no confirmation event of,
    /// though the Profile marks it verified.
    unconfirmed: std::sync::Mutex<Vec<String>>,
    /// The condition this owner's approved answer matches, if any; and the
    /// condition each proof was told the site holds.
    holds: std::sync::Mutex<Option<[u8; 32]>>,
    referenced: std::sync::Mutex<Vec<Option<[u8; 32]>>>,
    /// The Profile and claims presented of each question it was asked, and
    /// whether it can answer.
    freshness_asked: std::sync::Mutex<Vec<(sid_core::models::ProfileId, Vec<String>)>>,
    away: std::sync::atomic::AtomicBool,
    storage: Arc<dyn sid_plugin::storage::StorageBackend>,
}

impl RecordedPresentations {
    fn new(storage: Arc<dyn sid_plugin::storage::StorageBackend>) -> Self {
        Self {
            asked: Default::default(),
            approved: Default::default(),
            declined: Default::default(),
            requested: Default::default(),
            opened: Default::default(),
            attested: Default::default(),
            unconfirmed: Default::default(),
            holds: Default::default(),
            referenced: Default::default(),
            freshness_asked: Default::default(),
            away: Default::default(),
            storage,
        }
    }

    async fn version(
        &self,
        profile: sid_core::models::ProfileId,
    ) -> (sid_core::models::consent::ClaimValues, Vec<u8>) {
        let found = self
            .storage
            .get_profile_with_primary_contacts(profile)
            .await
            .unwrap()
            .unwrap();
        let values = sid_core::models::consent::claim_values(
            &found.profile,
            found.email.as_ref(),
            found.phone.as_ref(),
            None,
            jiff::Timestamp::now(),
        );
        let source = values
            .values
            .iter()
            .map(|(name, value)| format!("{name}={}\n", value.value))
            .collect::<String>()
            .into_bytes();
        (values, source)
    }
}

/// An approval of `choices` with nothing presented yet: [`client_opened`]
/// adds what the page presents.
fn approve(choices: Vec<(&str, ClaimSharing)>) -> crate::oauth::consent::SubmittedDecision {
    crate::oauth::consent::SubmittedDecision::Approve {
        choices: choices
            .into_iter()
            .map(|(name, sharing)| (name.to_owned(), sharing))
            .collect(),
        presented: Vec::new(),
        attested: Vec::new(),
        link_invitation: false,
    }
}

/// `decision` as the consent page submits it after `review`: an approval
/// with the opening of each shared value and the place of each approved
/// confirmation without value the review gave for the site, in ascending
/// order of name; anything else as given.
fn client_opened(
    review: &crate::oauth::consent::ConsentReview,
    decision: crate::oauth::consent::SubmittedDecision,
) -> crate::oauth::consent::SubmittedDecision {
    match decision {
        crate::oauth::consent::SubmittedDecision::Approve {
            choices,
            presented,
            attested,
            link_invitation,
        } if presented.is_empty() && attested.is_empty() => {
            let chosen = |name: &str| {
                choices
                    .iter()
                    .any(|(n, sharing)| n == name && *sharing != ClaimSharing::None)
            };
            let presented = review
                .presentable
                .iter()
                .flat_map(|p| &p.openings)
                .filter(|o| chosen(&o.name))
                .cloned()
                .collect();
            let attested = review
                .presentable
                .iter()
                .flat_map(|p| &p.inclusions)
                .filter(|i| chosen(&i.name))
                .cloned()
                .collect();
            crate::oauth::consent::SubmittedDecision::Approve {
                choices,
                presented,
                attested,
                link_invitation,
            }
        }
        other => other,
    }
}

/// The root this fake owner gives the version `source`.
fn fake_root(source: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(source).into()
}

/// This fake owner's opening of each `name=value` line of `source`, only of
/// `names` when given, in ascending order of name: the value, a salt and a
/// path fixed by the root.
fn fake_openings(
    source: &[u8],
    names: Option<&[String]>,
) -> Vec<sid_core::models::binding_disclosure::FieldOpening> {
    let root = fake_root(source);
    let mut openings: Vec<_> = String::from_utf8_lossy(source)
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let (name, value) = line.split_once('=')?;
            names
                .is_none_or(|names| names.iter().any(|n| n == name))
                .then(|| sid_core::models::binding_disclosure::FieldOpening {
                    name: name.to_owned(),
                    schema_version: "1".into(),
                    value: value.as_bytes().to_vec(),
                    salt: [3; 32],
                    leaf_index: u32::try_from(index).unwrap(),
                    siblings: vec![root],
                })
        })
        .collect();
    openings.sort_by(|a, b| a.name.cmp(&b.name));
    openings
}

#[async_trait::async_trait]
impl crate::oauth::OwnPresentations for RecordedPresentations {
    // The sealed form here: the source's lines, then each refused claim as
    // `!name;`, each one reviewed without a value as `?name;`, then each
    // shared one as `name;` (`+name;` when subscribed, `@name;` when only its
    // confirmation is).
    async fn review(
        &self,
        profile: sid_core::models::ProfileId,
        _: OrgId,
        held: Option<&sid_core::models::binding_disclosure::ApprovedBindingDisclosure>,
    ) -> Result<crate::oauth::ReviewedSource, crate::oauth::PresentationRefused> {
        use sid_core::models::consent::{ClaimRequest, ClaimSubscription, ClaimType};
        let (values, source) = self.version(profile).await;
        let decisions = held
            .map(|held| {
                let sealed = String::from_utf8(held.sealed.clone()).unwrap();
                sealed.rsplit('\n').next().unwrap_or_default().to_owned()
            })
            .unwrap_or_default();
        let tokens = || decisions.split(';').filter(|token| !token.is_empty());
        let kept = tokens()
            .map(|token| {
                let name = token.trim_start_matches(['!', '+', '?', '@']);
                let mut request = ClaimRequest::optional(
                    name,
                    if token.starts_with('@') {
                        ClaimType::Attestation
                    } else {
                        ClaimType::Data
                    },
                );
                if token.starts_with('+') {
                    request.subscription = ClaimSubscription::Preferred;
                }
                request
            })
            .collect();
        let openings = fake_openings(&source, None);
        // As an owner confirms only a contact whose code its mailbox
        // returned: a value the Profile holds verified, never a name.
        let unconfirmed = self.unconfirmed.lock().unwrap().clone();
        let confirmed = openings
            .iter()
            .map(|o| o.name.clone())
            .filter(|name| {
                values
                    .values
                    .iter()
                    .any(|(held, value)| held == name && value.verified == Some(true))
            })
            .filter(|name| !unconfirmed.contains(name))
            .collect();
        Ok(crate::oauth::ReviewedSource {
            root: fake_root(&source),
            source,
            kept,
            openings,
            confirmed,
        })
    }

    // The sealed decisions by name, sharing mode and confirmation alone; a
    // value with its verification is never decided in this form.
    async fn held_answer(
        &self,
        _: sid_core::models::ProfileId,
        _: OrgId,
        held: &sid_core::models::binding_disclosure::ApprovedBindingDisclosure,
        requested: &[sid_core::models::consent::ClaimRequest],
    ) -> Result<crate::oauth::SiteDisclosure, crate::oauth::PresentationRefused> {
        use sid_core::models::consent::{ClaimLevel, ClaimType};
        let sealed = String::from_utf8(held.sealed.clone()).unwrap();
        let decisions = sealed.rsplit('\n').next().unwrap_or_default();
        let decided = |token: String| decisions.split(';').any(|held| held == token);
        let mut answer = crate::oauth::SiteDisclosure {
            requested: requested.iter().map(|r| r.claim_name.clone()).collect(),
            ..Default::default()
        };
        for request in requested {
            let name = request.claim_name.clone();
            let bare = request.claim_type == ClaimType::Data && !request.requires_verification;
            if bare
                && (decided(name.clone()) && request.admits(ClaimSharing::Static)
                    || decided(format!("+{name}")) && request.admits(ClaimSharing::Subscribed))
            {
                answer.presented.push(name);
            } else if request.claim_type == ClaimType::Attestation && decided(format!("@{name}")) {
                answer.verified.push(name);
            } else if bare && request.level != ClaimLevel::Required && decided(format!("!{name}")) {
                answer.declined.push(name);
            } else if !sid_core::models::binding_disclosure::holds_absent(&held.absent, request) {
                answer.undecided.push(name);
            }
        }
        Ok(answer)
    }

    // The sealed source's lines name each value of the approved version;
    // only a name its decisions share is opened.
    async fn held_presentation(
        &self,
        _: sid_core::models::ProfileId,
        _: OrgId,
        held: &sid_core::models::binding_disclosure::ApprovedBindingDisclosure,
        names: &[String],
    ) -> Result<crate::oauth::HeldPresentation, crate::oauth::PresentationRefused> {
        let sealed = String::from_utf8(held.sealed.clone()).unwrap();
        let (source, decisions) = sealed
            .rsplit_once('\n')
            .map(|(lines, decisions)| (format!("{lines}\n").into_bytes(), decisions))
            .unwrap_or_default();
        let shared: Vec<String> = names
            .iter()
            .filter(|name| {
                decisions
                    .split(';')
                    .any(|token| token.trim_start_matches('+') == name.as_str())
            })
            .cloned()
            .collect();
        Ok(crate::oauth::HeldPresentation {
            revision: held.revision,
            root: fake_root(&source),
            shared: fake_openings(&source, Some(&shared)),
            attested: Vec::new(),
        })
    }

    async fn seal(
        &self,
        approval: crate::oauth::ApprovalToSeal<'_>,
    ) -> Result<Vec<u8>, crate::oauth::SealRefused> {
        if self.version(approval.profile).await.1 != approval.source {
            return Err(crate::oauth::SealRefused::Stale("changed".into()));
        }
        let mut sealed = approval.source.to_vec();
        for grant in approval.approved.iter().filter(|g| !g.is_active()) {
            sealed.push(b'!');
            sealed.extend_from_slice(grant.claim_name.as_bytes());
            sealed.push(b';');
        }
        for name in approval.absent {
            sealed.push(b'?');
            sealed.extend_from_slice(name.as_bytes());
            sealed.push(b';');
        }
        for grant in approval.approved.iter().filter(|g| g.is_active()) {
            if grant.claim_type == sid_core::models::consent::ClaimType::Attestation {
                sealed.push(b'@');
            } else if grant.mode == sid_core::models::ConsentMode::Subscribed {
                sealed.push(b'+');
            }
            sealed.extend_from_slice(grant.claim_name.as_bytes());
            sealed.push(b';');
        }
        Ok(sealed)
    }

    // Matches exactly the condition it was set to hold.
    async fn answers_held(
        &self,
        query: crate::oauth::HeldAnswerQuery<'_>,
    ) -> Result<bool, crate::oauth::PresentationRefused> {
        let holds = *self.holds.lock().unwrap();
        Ok(holds == Some(query.offer.condition))
    }

    // Every presented value stands.
    async fn freshness_of(
        &self,
        query: crate::oauth::claim_freshness::FreshnessQuery<'_>,
    ) -> Result<sid_fed::claim_freshness::CopyFreshness, crate::oauth::PresentationRefused> {
        let presented = query.disclosure.presented.clone();
        self.freshness_asked
            .lock()
            .unwrap()
            .push((query.profile, presented.clone()));
        if self.away.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::oauth::PresentationRefused::Unavailable(
                "away".into(),
            ));
        }
        Ok(sid_fed::claim_freshness::CopyFreshness::Facts(
            presented
                .into_iter()
                .map(|name| sid_fed::claim_freshness::FactFreshness {
                    name,
                    value: Some(true),
                    confirmation: None,
                })
                .collect(),
        ))
    }

    async fn present(
        &self,
        sign_in: crate::oauth::PresentedSignIn<'_>,
    ) -> Result<Vec<u8>, crate::oauth::PresentationRefused> {
        self.referenced
            .lock()
            .unwrap()
            .push(sign_in.offered.map(|offer| offer.condition));
        // The latest committed disclosure, read by this owner itself.
        let scope =
            sid_core::models::BindingScope::try_from(sign_in.recipient.to_string()).unwrap();
        let approved =
            sid_plugin::authorization_operation::AuthorizationOperationStore::approved_binding_disclosure(
                self.storage.as_ref(),
                sign_in.profile,
                &scope,
            )
            .await
            .unwrap();
        // Each name with its value in that revision, in the revision's order.
        let sealed = approved
            .as_ref()
            .map(|a| String::from_utf8(a.sealed.clone()).unwrap())
            .unwrap_or_default();
        let (lines, decisions) = sealed.rsplit_once('\n').unwrap_or_default();
        let shared: Vec<(String, String)> = decisions
            .split(';')
            .map(|token| token.trim_start_matches('+'))
            .filter_map(|name| {
                lines
                    .lines()
                    .filter_map(|line| line.split_once('='))
                    .find(|(held, _)| *held == name)
                    .map(|(name, value)| (name.to_owned(), value.to_owned()))
            })
            .collect();
        self.asked.lock().unwrap().push(sign_in.disclosure.map(|d| {
            let presented = shared
                .iter()
                .filter(|(name, _)| d.presented.contains(name))
                .cloned()
                .collect();
            (presented, shared.clone())
        }));
        self.approved
            .lock()
            .unwrap()
            .push(approved.map(|a| (a.revision, a.sealed)));
        self.requested.lock().unwrap().push(
            sign_in
                .disclosure
                .map(|d| d.requested.clone())
                .unwrap_or_default(),
        );
        self.declined.lock().unwrap().push(
            sign_in
                .disclosure
                .map(|d| d.declined.clone())
                .unwrap_or_default(),
        );
        self.opened.lock().unwrap().push(
            sign_in
                .openings
                .iter()
                .map(|o| (o.name.clone(), String::from_utf8(o.value.clone()).unwrap()))
                .collect(),
        );
        self.attested.lock().unwrap().push((
            sign_in.attested.iter().map(|i| i.name.clone()).collect(),
            sign_in
                .disclosure
                .map(|d| d.verified.clone())
                .unwrap_or_default(),
        ));
        Ok(b"proof".to_vec())
    }
}

// A source answers a site's question about the fields it was given only
// while everything that lets it ask stands: the client registered here for
// exactly that site, the Binding allocated for its organization, and the
// holder's consent to that client for the claims asked. Withdrawing the
// client leaves the site its key, and its questions are refused. Every
// refusal is the same one, before the evidence is read; evidence that cannot
// be read is no refusal. Bug prevented: a withdrawn client reading statuses
// with the key it still holds, or one application asking about claims the
// holder approved for another.
#[tokio::test]
async fn a_source_answers_only_a_question_its_client_may_ask() {
    use sid_core::models::consent::{ClaimRequest, ClaimType, ConsentRecord, ConsentStatus};
    use sid_core::models::{BindingScope, Profile};
    use sid_fed::claim_freshness::CopyFreshness;
    use sid_plugin::claim_freshness::FreshnessRefused;
    let audit = || AuditEntry::system("test", "freshness");
    let i = installed().await;
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site.hold(&i.admin, certificate, vec![]).await.unwrap();
    let admission = i
        .site
        .admission(&i.admin, &Mount::parse(&i.mount).unwrap())
        .await
        .unwrap();
    let issuer = sid_authn::issuer::ensure_local_issuer(
        i.storage.as_ref(),
        keys().as_ref(),
        &url::Url::parse(ISSUER).unwrap(),
        i.organization,
    )
    .await
    .unwrap();
    i.storage
        .ensure_system_project(audit().into())
        .await
        .unwrap();
    let now = jiff::Timestamp::now();
    let register = |client_id: &'static str, admission: Option<Vec<u8>>| {
        let (storage, organization) = (i.storage.clone(), i.organization);
        async move {
            let app = sid_core::models::Application {
                id: sid_core::models::ApplicationId::generate(),
                project_id: sid_core::models::ProjectId::SYSTEM,
                name: client_id.into(),
                system: None,
                operated_by_organization: false,
                pages: None,
                revision: 0,
                created_at: now,
                updated_at: now,
            };
            let mut client = crate::test_support::web_client();
            client.client_id = client_id.into();
            client.participant_admission = admission;
            client.org_id = Some(organization);
            client.application_id = app.id;
            storage
                .create_application(
                    &app,
                    Some(&client),
                    None,
                    AuditEntry::system("test", "client").into(),
                )
                .await
                .unwrap();
            client
        }
    };
    let client = register("site-b", Some(admission.clone())).await;
    register("site-b-second", Some(admission)).await;
    register("ordinary", None).await;
    let presented = Arc::new(RecordedPresentations::new(i.storage.clone()));
    let oauth = crate::test_support::oauth(
        i.storage.clone(),
        &issuer,
        OrgId::generate(),
        i.recipient.clone(),
        presented.clone(),
    );

    // The holder approved the given name alone for that organization and
    // admitted the first client, whose own consent grants no claim: the
    // approval may have come through another application or route.
    let holder = Profile::new(Some("holder"));
    i.storage
        .create_profile(&holder, audit().into())
        .await
        .unwrap();
    let bound = |scope: String| {
        let storage = i.storage.clone();
        async move {
            storage
                .service_binding(
                    holder.id,
                    &BindingScope::try_from(scope).unwrap(),
                    AuditEntry::system("test", "binding").into(),
                )
                .await
                .unwrap()
                .binding_id
        }
    };
    let binding = bound(i.organization.to_string()).await;
    let elsewhere = bound(OrgId::generate().to_string()).await;
    let mut consent = ConsentRecord::new(holder.id, client.client_id.clone());
    consent.status = ConsentStatus::Active;
    i.storage
        .create_consent(&consent, audit().into())
        .await
        .unwrap();
    use sid_core::models::binding_disclosure::{
        ApprovedBindingDisclosure, BindingDisclosure, BindingDisclosureDecisionId,
    };
    i.storage
        .import_binding_disclosure(
            &BindingDisclosure::Approved(ApprovedBindingDisclosure {
                profile_id: holder.id,
                recipient: BindingScope::try_from(i.organization.to_string()).unwrap(),
                revision: 1,
                source: b"given_name=Ann\n".to_vec(),
                sealed: b"given_name=Ann\ngiven_name;".to_vec(),
                absent: Vec::new(),
                decided_by: BindingDisclosureDecisionId(uuid::Uuid::now_v7()),
                updated_at: now,
            }),
            audit().into(),
        )
        .await
        .unwrap();

    // The site's signed question.
    let given = ClaimRequest::optional("given_name", ClaimType::Data);
    let question = |issuer: String,
                    client_id: &'static str,
                    binding: sid_core::models::BindingId,
                    claims: Vec<ClaimRequest>| {
        let site = &i.site;
        async move {
            let held = sid_fed::held_disclosure::HeldAnswer {
                source: None,
                binding: binding.into(),
                revision: 1,
                complete: false,
                root: [7; 32],
                answered: Vec::new(),
                declined: Vec::new(),
                disclosed_fields: serde_json::Map::new(),
                attestations: serde_json::Map::new(),
                confirmations: serde_json::Map::new(),
            };
            site.sign_freshness_request((&issuer, client_id), &held, &claims, SystemTime::now())
                .await
                .unwrap()
                .unwrap()
                .0
        }
    };
    let here = || issuer.canonical_url.clone();
    let ask = |jws: Vec<u8>| {
        let oauth = &oauth;
        async move { oauth.claim_freshness("", &jws, SystemTime::now()).await }
    };
    let permitted = question(here(), "site-b", binding, vec![given.clone()]).await;
    let answered = ask(permitted.clone()).await.unwrap();
    assert!(
        matches!(&answered, CopyFreshness::Facts(facts) if facts.len() == 1),
        "{answered:?}"
    );
    assert_eq!(
        *presented.freshness_asked.lock().unwrap(),
        [(holder.id, vec!["given_name".to_owned()])]
    );

    let family = ClaimRequest::required("family_name", ClaimType::Data);
    let mut forged = permitted.clone();
    let at = forged.len() / 3;
    forged[at] ^= 1;
    for (what, jws) in [
        ("forged", forged),
        (
            "another issuer",
            question(
                "https://other.sid.example.com".into(),
                "site-b",
                binding,
                vec![given.clone()],
            )
            .await,
        ),
        (
            "an unknown client",
            question(here(), "nobody", binding, vec![given.clone()]).await,
        ),
        (
            "a client that is no site",
            question(here(), "ordinary", binding, vec![given.clone()]).await,
        ),
        (
            "a client the holder gave nothing",
            question(here(), "site-b-second", binding, vec![given.clone()]).await,
        ),
        (
            "another organization's binding",
            question(here(), "site-b", elsewhere, vec![given.clone()]).await,
        ),
        (
            "an unknown binding",
            question(
                here(),
                "site-b",
                sid_core::models::BindingId::generate(),
                vec![given.clone()],
            )
            .await,
        ),
        (
            "a required claim not approved",
            question(here(), "site-b", binding, vec![family]).await,
        ),
    ] {
        let refused = ask(jws).await;
        assert!(
            matches!(refused, Err(FreshnessRefused::NotPermitted)),
            "{what}: {refused:?}"
        );
    }
    // Sent to `/i/{handle}`, where this root-addressed issuer is not.
    let misrouted = oauth
        .claim_freshness(issuer.handle.as_str(), &permitted, SystemTime::now())
        .await;
    assert!(
        matches!(misrouted, Err(FreshnessRefused::NotPermitted)),
        "{misrouted:?}"
    );
    // The time the site signed for has passed.
    let late = oauth
        .claim_freshness(
            "",
            &permitted,
            SystemTime::now() + std::time::Duration::from_secs(3600),
        )
        .await;
    assert!(
        matches!(late, Err(FreshnessRefused::NotPermitted)),
        "{late:?}"
    );
    assert_eq!(presented.freshness_asked.lock().unwrap().len(), 1);

    presented
        .away
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let away = ask(permitted.clone()).await;
    assert!(
        matches!(away, Err(FreshnessRefused::Unavailable { .. })),
        "{away:?}"
    );
    presented
        .away
        .store(false, std::sync::atomic::Ordering::SeqCst);

    // The client is withdrawn; the site still holds its key.
    let mut withdrawn = i
        .storage
        .get_oauth2_client("site-b")
        .await
        .unwrap()
        .unwrap();
    withdrawn.active = false;
    assert!(
        i.storage
            .update_oauth2_client(&withdrawn, audit().into())
            .await
            .unwrap()
    );
    let asked = question(here(), "site-b", binding, vec![given.clone()]).await;
    let refused = ask(asked).await;
    assert!(
        matches!(refused, Err(FreshnessRefused::NotPermitted)),
        "{refused:?}"
    );

    // Registered again, but the holder withdrew the consent.
    let mut restored = i
        .storage
        .get_oauth2_client("site-b")
        .await
        .unwrap()
        .unwrap();
    restored.active = true;
    assert!(
        i.storage
            .update_oauth2_client(&restored, audit().into())
            .await
            .unwrap()
    );
    let asked = question(here(), "site-b", binding, vec![given]).await;
    ask(asked.clone()).await.unwrap();
    i.storage
        .revoke_consents_by_profile(holder.id, audit().into())
        .await
        .unwrap();
    let refused = ask(asked).await;
    assert!(
        matches!(refused, Err(FreshnessRefused::NotPermitted)),
        "{refused:?}"
    );
}

/// The source's issuer serving the organization of `i`'s enrolled site, a
/// foreign recipient to an installation of another organization, and the
/// site's client there, registered with the resource its codes are for.
pub(super) async fn registered_client(
    i: &Installed,
) -> (sid_core::models::OidcIssuer, sid_core::models::OAuth2Client) {
    let mount = Mount::parse(&i.mount).unwrap();
    let admission = i.site.admission(&i.admin, &mount).await.unwrap();
    let issuer = sid_authn::issuer::ensure_local_issuer(
        i.storage.as_ref(),
        keys().as_ref(),
        &url::Url::parse(ISSUER).unwrap(),
        i.organization,
    )
    .await
    .unwrap();
    i.storage
        .ensure_system_project(AuditEntry::system("test", "project").into())
        .await
        .unwrap();
    let now = jiff::Timestamp::now();
    let app = sid_core::models::Application {
        id: sid_core::models::ApplicationId::generate(),
        project_id: sid_core::models::ProjectId::SYSTEM,
        name: "Site B".into(),
        system: None,
        operated_by_organization: false,
        pages: None,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    let resource = sid_core::models::ProtectedResource {
        id: sid_core::models::ResourceId::generate(),
        application_id: Some(app.id),
        issuer_id: issuer.id,
        indicator: sid_core::models::ResourceIndicator::parse("https://site-b.sid.example.com/api")
            .unwrap(),
        scopes: vec![],
        state: sid_core::models::ResourceState::Active,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    let mut client = crate::test_support::web_client();
    client.participant_admission = Some(admission);
    client.redirect_uris = vec![format!("{}/auth/federation/callback", i.mount)];
    client.allowed_scopes = vec!["openid".into(), "profile".into()];
    client.org_id = Some(i.organization);
    client.application_id = app.id;
    client.default_resource = Some(resource.id);
    i.storage
        .create_application(
            &app,
            Some(&client),
            Some(&resource),
            AuditEntry::system("test", "client").into(),
        )
        .await
        .unwrap();
    i.storage
        .set_resource_access(
            &sid_core::models::ResourceAccess {
                client_id: client.client_id.clone(),
                resource_id: resource.id,
                scopes: vec![],
                created_at: now,
            },
            AuditEntry::system("test", "access").into(),
        )
        .await
        .unwrap();
    i.storage
        .insert_organization_reference(
            &sid_core::models::OrganizationReference::new(i.organization),
            AuditEntry::system("test", "reference").into(),
        )
        .await
        .ok();
    (issuer, client)
}

// At the source of a direct entry, a site's signed request is what the
// holder reviews, requires and presents, on both outcomes of an
// authorization. Without a prior consent the request is held for review
// with exactly the signed claims (a scope adds none); an approval of the
// required given name continues into a code whose proof discloses it; the
// next request is answered at once from that consent with the same
// disclosure. A holder who refuses the required claim gets access_denied
// and no Binding is allocated for the site. Bug prevented: the
// continuation losing the site's request and refusing every approved
// entry, a required claim refused before the holder could decide, or a
// Binding made for an entry the holder refused.
#[tokio::test]
async fn a_direct_entry_follows_the_holders_decision_on_its_sites_request() {
    use sid_core::models::consent::{ClaimRequest, ClaimType};
    use sid_core::models::{AuthorizationStatus, Profile, Session};
    let i = installed().await;
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site.hold(&i.admin, certificate, vec![]).await.unwrap();
    let (issuer, client) = registered_client(&i).await;
    let presented = Arc::new(RecordedPresentations::new(i.storage.clone()));
    let oauth = crate::test_support::oauth(
        i.storage.clone(),
        &issuer,
        OrgId::generate(),
        i.recipient.clone(),
        presented.clone(),
    );
    let sign_in = crate::test_support::sign_in(i.storage.clone());

    // A holder with `given_name`, signed in at the source.
    let holder = |name: &'static str, given_name: Option<&'static str>| {
        let storage = i.storage.clone();
        let sign_in = &sign_in;
        async move {
            let mut profile = Profile::new(Some(name));
            profile.given_name = given_name.map(str::to_owned);
            storage
                .create_profile(&profile, AuditEntry::system("test", "holder").into())
                .await
                .unwrap();
            let signed_in = crate::test_support::password_sign_in(
                sign_in,
                &profile,
                None,
                sid_authn::sign_in_delivery::CeremonyClient::Browser,
                None,
            )
            .await;
            let session = storage
                .get_session(signed_in.session_id)
                .await
                .unwrap()
                .unwrap();
            (profile, session)
        }
    };
    let claims = vec![ClaimRequest::required("given_name", ClaimType::Data)];
    // A request of the site's `client` for `claims`, naming the answer the
    // site holds when `held` is given, with the condition it signed.
    let request_holding =
        |client: sid_core::models::OAuth2Client,
         state: &str,
         claims: Vec<ClaimRequest>,
         held: Option<sid_fed::held_disclosure::HeldAnswer>| {
            let (site, issuer) = (&i.site, &issuer);
            let state = state.to_owned();
            async move {
                let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
                let redirect_uri = client.redirect_uris[0].clone();
                let signed = site
                    .sign_disclosure_request(&sid_authn::federated_entry::SignedEntry {
                        issuer: &issuer.canonical_url,
                        client_id: &client.client_id,
                        redirect_uri: &redirect_uri,
                        nonce: "n-1",
                        state: &state,
                        code_challenge: challenge,
                        not_after: jiff::Timestamp::now() + jiff::SignedDuration::from_secs(300),
                        claims: &claims,
                        held_answer: held.as_ref(),
                        invitation: None,
                    })
                    .await
                    .unwrap();
                let condition = signed.condition.as_deref().map(|payload| {
                    sid_fed::disclosure_request::DisclosureRequest::read(payload)
                        .unwrap()
                        .held_disclosure
                        .unwrap()
                });
                let statement: serde_json::Value =
                    serde_json::from_slice(&signed.statement).unwrap();
                (
                    condition,
                    sid_proto::sid::v1::OAuth2AuthorizeRequest {
                        client_id: client.client_id.clone(),
                        redirect_uri,
                        response_type: "code".into(),
                        // A scope asks the OIDC answer for its claims, never the proof.
                        scope: Some("openid profile".into()),
                        state: Some(state),
                        code_challenge: Some(challenge.into()),
                        code_challenge_method: Some("S256".into()),
                        nonce: Some("n-1".into()),
                        issuer_handle: issuer.handle.to_string(),
                        claims: Some(
                            serde_json::json!({
                                "id_token": {
                                    sid_core::models::claim_mapping::PRESENTATION_CLAIM: {
                                        "essential": true,
                                        "sid_disclosure": statement,
                                    }
                                }
                            })
                            .to_string(),
                        ),
                        ..Default::default()
                    },
                )
            }
        };
    let request_of =
        |client: sid_core::models::OAuth2Client, state: &str, claims: Vec<ClaimRequest>| {
            let request = request_holding(client, state, claims, None);
            async move { request.await.1 }
        };
    let request_for =
        |state: &str, claims: Vec<ClaimRequest>| request_of(client.clone(), state, claims);
    let request = |state: &str| request_for(state, claims.clone());
    // The holder's decision on the review page, as the consent page makes
    // it: reviewed, then submitted with the review's CSRF value. An approval
    // presents the shared values the review opened for the site, as the
    // page checks and sends them. Boxed: this test makes many decisions, and
    // its own frame would hold each of them.
    let decide = |operation: sid_core::models::AuthorizationOperationId,
                  session: Session,
                  decision: crate::oauth::consent::SubmittedDecision| {
        let (oauth, sign_in, issuer) = (&oauth, &sign_in, &issuer);
        Box::pin(async move {
            let review = oauth
                .review_consent(
                    sign_in,
                    issuer,
                    Some(&session),
                    crate::oauth::consent::Interaction::InProcess,
                    operation,
                )
                .await
                .unwrap();
            let decision = client_opened(&review, decision);
            oauth
                .submit_consent(
                    sign_in,
                    issuer,
                    Some(&session),
                    crate::oauth::consent::Interaction::InProcess,
                    crate::oauth::consent::Submission {
                        operation,
                        revision: review.operation.revision,
                        csrf: review.csrf.to_vec(),
                        decision,
                    },
                )
                .await
                .map(|_| ())
        })
    };
    let owed = |authorized: crate::oauth::authorization::Authorized| match authorized {
        crate::oauth::authorization::Authorized::ConsentOwed(operation) => *operation,
        _ => panic!("reviewed first"),
    };
    // An entry the holder's consent covers that presents held values: the
    // holder's page presents them as the review opened them, without a
    // choice, and the issuer continues.
    let present_operation = |id: sid_core::models::AuthorizationOperationId, session: Session| {
        let (oauth, sign_in, issuer) = (&oauth, &sign_in, &issuer);
        async move {
            let review = oauth
                .review_consent(
                    sign_in,
                    issuer,
                    Some(&session),
                    crate::oauth::consent::Interaction::InProcess,
                    id,
                )
                .await
                .unwrap();
            oauth
                .submit_consent(
                    sign_in,
                    issuer,
                    Some(&session),
                    crate::oauth::consent::Interaction::InProcess,
                    crate::oauth::consent::Submission {
                        operation: id,
                        revision: review.operation.revision,
                        csrf: review.csrf.to_vec(),
                        decision: {
                            let held = review.presentation.unwrap();
                            crate::oauth::consent::SubmittedDecision::Present {
                                presented: held.shared,
                                attested: held.attested,
                            }
                        },
                    },
                )
                .await
                .unwrap();
            oauth
                .continue_operation(sign_in, issuer, Some(session), id)
                .await
                .unwrap()
        }
    };
    let present_held = |authorized: crate::oauth::authorization::Authorized, session: Session| {
        let (oauth, present_operation) = (&oauth, &present_operation);
        async move {
            let crate::oauth::authorization::Authorized::PresentationOwed(held) = authorized else {
                panic!("the held disclosure is presented by the holder's page");
            };
            let id = oauth.hold_for_consent(&held).await.unwrap();
            present_operation(id, session).await
        }
    };
    let bindings = |profile: sid_core::models::ProfileId| {
        let storage = i.storage.clone();
        async move { storage.list_service_bindings(profile).await.unwrap().len() }
    };
    let dmitry = || {
        Some((
            vec![("given_name".to_owned(), "Dmitry".to_owned())],
            vec![("given_name".to_owned(), "Dmitry".to_owned())],
        ))
    };

    // Approved: review, continuation, code, proof with the given name.
    let (profile, session) = holder("approving", Some("Dmitry")).await;
    let held = owed(
        oauth
            .authorize_with(&client, &issuer, &session, request("s-1").await, false)
            .await
            .unwrap(),
    );
    assert_eq!(held.site_request.as_deref(), Some(claims.as_slice()));
    assert_eq!(held.claim_requests, claims, "nothing disclosed before");
    assert_eq!(held.status, AuthorizationStatus::AwaitingConsent);
    // The review ends with the last second the site signed its request for
    // (five minutes here), not with the issuer's longer review limit: a
    // decision after the site gave up on its entry allocates nothing.
    assert!(
        held.expires_at <= jiff::Timestamp::now() + jiff::SignedDuration::from_secs(301),
        "the review outlives the site's request: {}",
        held.expires_at
    );
    let id = oauth.hold_for_consent(&held).await.unwrap();
    decide(
        id,
        session.clone(),
        approve(vec![("given_name", ClaimSharing::Static)]),
    )
    .await
    .unwrap();
    let continued = oauth
        .continue_operation(&sign_in, &issuer, Some(session.clone()), id)
        .await
        .unwrap();
    assert!(matches!(
        continued.outcome,
        crate::oauth::authorization::BrowserAuthorization::Answer(_)
    ));
    assert_eq!(presented.asked.lock().unwrap().last().unwrap(), &dmitry());
    assert_eq!(bindings(profile.id).await, 1);
    // The approval committed the Binding's disclosure, sealed over the
    // reviewed version, and the proof was given it.
    let (first_revision, first_sealed) = presented
        .approved
        .lock()
        .unwrap()
        .last()
        .cloned()
        .flatten()
        .unwrap();
    assert_eq!(first_revision, 1);
    assert!(first_sealed.ends_with(b"given_name;"), "{first_sealed:?}");
    // The proof presents exactly what the holder's page opened and checked.
    assert_eq!(
        presented.opened.lock().unwrap().last().unwrap(),
        &vec![("given_name".to_owned(), "Dmitry".to_owned())]
    );

    // The next entry: the consent stands, so no decision is asked, but the
    // values come only from the holder's page, which presents the held
    // disclosure's openings without a choice. Nothing is granted again.
    let again = oauth
        .authorize_with(&client, &issuer, &session, request("s-2").await, false)
        .await
        .unwrap();
    let crate::oauth::authorization::Authorized::PresentationOwed(held) = again else {
        panic!("the held disclosure is presented by the holder's page");
    };
    assert_eq!(held.status, AuthorizationStatus::AwaitingPresentation);
    assert!(held.claim_requests.is_empty(), "nothing is reviewed");
    let id = oauth.hold_for_consent(&held).await.unwrap();
    let review = oauth
        .review_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            id,
        )
        .await
        .unwrap();
    let shown = review.presentation.clone().expect("a held presentation");
    assert_eq!(shown.revision, first_revision);
    assert!(review.requests.is_empty() && review.presentable.is_none());
    let submit = |decision| {
        oauth.submit_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            crate::oauth::consent::Submission {
                operation: id,
                revision: review.operation.revision,
                csrf: review.csrf.to_vec(),
                decision,
            },
        )
    };
    // No decision is taken on it, and no presentation names more or less
    // than the held values asked for.
    assert!(matches!(
        submit(approve(vec![("given_name", ClaimSharing::Static)])).await,
        Err(crate::oauth::consent::ConsentError::NotThisStep)
    ));
    assert!(matches!(
        submit(crate::oauth::consent::SubmittedDecision::Deny).await,
        Err(crate::oauth::consent::ConsentError::NotThisStep)
    ));
    // A value other than the held one is not presented.
    let present = |presented| crate::oauth::consent::SubmittedDecision::Present {
        presented,
        attested: Vec::new(),
    };
    let mut forged = shown.shared.clone();
    forged[0].value = b"Mallory".to_vec();
    assert!(matches!(
        submit(present(forged)).await,
        Err(crate::oauth::consent::ConsentError::Presentation(_))
    ));
    assert!(matches!(
        submit(present(Vec::new())).await,
        Err(crate::oauth::consent::ConsentError::Presentation(_))
    ));
    submit(present(shown.shared.clone())).await.unwrap();
    let continued = oauth
        .continue_operation(&sign_in, &issuer, Some(session.clone()), id)
        .await
        .unwrap();
    assert!(matches!(
        continued.outcome,
        crate::oauth::authorization::BrowserAuthorization::Answer(_)
    ));
    assert_eq!(
        presented.opened.lock().unwrap().last().unwrap(),
        &vec![("given_name".to_owned(), "Dmitry".to_owned())]
    );
    assert_eq!(presented.asked.lock().unwrap().len(), 2);
    assert_eq!(presented.asked.lock().unwrap().last().unwrap(), &dmitry());
    assert_eq!(
        presented.approved.lock().unwrap().last().cloned().flatten(),
        Some((first_revision, first_sealed.clone())),
        "the same committed disclosure, no other revision"
    );

    // A review asked again and denied: access_denied for the site's
    // callback, no Binding added, the disclosure approved before intact.
    let held = owed(
        oauth
            .authorize_with(&client, &issuer, &session, request("s-3").await, true)
            .await
            .unwrap(),
    );
    let id = oauth.hold_for_consent(&held).await.unwrap();
    decide(
        id,
        session.clone(),
        crate::oauth::consent::SubmittedDecision::Deny,
    )
    .await
    .unwrap();
    let denied = oauth
        .continue_operation(&sign_in, &issuer, Some(session.clone()), id)
        .await
        .unwrap();
    assert_eq!(denied.redirect_uri, client.redirect_uris[0]);
    assert!(matches!(
        denied.outcome,
        crate::oauth::authorization::BrowserAuthorization::Denied
    ));
    assert_eq!(bindings(profile.id).await, 1);
    assert_eq!(presented.asked.lock().unwrap().len(), 2);
    let kept = i
        .storage
        .get_consent_by_client(profile.id, &client.client_id)
        .await
        .unwrap()
        .unwrap();
    let given = kept
        .grants
        .iter()
        .find(|g| g.claim_name == "given_name")
        .unwrap();
    assert!(given.is_active());
    assert_eq!(given.disclosed.as_ref().unwrap().value, "Dmitry");

    // The source renamed the holder; the site now asks only for the family
    // name. The review covers the whole replacement: the new family name
    // and the given name disclosed before, with its value now. Only the
    // family name is presented; the approved disclosure holds both.
    let mut renamed = i.storage.get_profile(profile.id).await.unwrap().unwrap();
    renamed.given_name = Some("Vasily".into());
    renamed.family_name = Some("Prudnikov".into());
    i.storage
        .update_profile(&renamed, AuditEntry::system("test", "rename").into())
        .await
        .unwrap();
    let family = vec![ClaimRequest::optional("family_name", ClaimType::Data)];
    let held = owed(
        oauth
            .authorize_with(
                &client,
                &issuer,
                &session,
                request_for("s-5", family.clone()).await,
                false,
            )
            .await
            .unwrap(),
    );
    assert_eq!(held.site_request.as_deref(), Some(family.as_slice()));
    let reviewed: Vec<&str> = held
        .claim_requests
        .iter()
        .map(|r| r.claim_name.as_str())
        .collect();
    assert_eq!(reviewed, ["family_name", "given_name"]);
    let id = oauth.hold_for_consent(&held).await.unwrap();
    // The version changed between the review and the decision: nothing is
    // sealed or committed, the operation awaits a new review.
    let review = oauth
        .review_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            id,
        )
        .await
        .unwrap();
    let mut changed = i.storage.get_profile(profile.id).await.unwrap().unwrap();
    changed.given_name = Some("Vasya".into());
    i.storage
        .update_profile(&changed, AuditEntry::system("test", "rename").into())
        .await
        .unwrap();
    let outcome = oauth
        .submit_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            crate::oauth::consent::Submission {
                operation: id,
                revision: review.operation.revision,
                csrf: review.csrf.to_vec(),
                decision: client_opened(
                    &review,
                    approve(vec![
                        ("family_name", ClaimSharing::Static),
                        ("given_name", ClaimSharing::Static),
                    ]),
                ),
            },
        )
        .await;
    assert!(
        matches!(outcome, Err(crate::oauth::consent::ConsentError::Stale)),
        "{:?}",
        outcome.map(|_| ())
    );
    let mut renamed = i.storage.get_profile(profile.id).await.unwrap().unwrap();
    renamed.given_name = Some("Vasily".into());
    i.storage
        .update_profile(&renamed, AuditEntry::system("test", "rename").into())
        .await
        .unwrap();
    decide(
        id,
        session.clone(),
        approve(vec![
            ("family_name", ClaimSharing::Static),
            ("given_name", ClaimSharing::Static),
        ]),
    )
    .await
    .unwrap();
    oauth
        .continue_operation(&sign_in, &issuer, Some(session.clone()), id)
        .await
        .unwrap();
    assert_eq!(
        presented.asked.lock().unwrap().last().unwrap(),
        &Some((
            vec![("family_name".to_owned(), "Prudnikov".to_owned())],
            vec![
                ("family_name".to_owned(), "Prudnikov".to_owned()),
                ("given_name".to_owned(), "Vasily".to_owned()),
            ],
        ))
    );
    // The replacement committed one revision on, sealed over the renamed
    // version with both approved claims.
    let (revision, sealed) = presented
        .approved
        .lock()
        .unwrap()
        .last()
        .cloned()
        .flatten()
        .unwrap();
    assert_eq!(revision, first_revision + 1);
    assert!(sealed.ends_with(b"family_name;given_name;"), "{sealed:?}");
    assert!(
        String::from_utf8_lossy(&sealed).contains("Vasily"),
        "{sealed:?}"
    );

    // A request that needs updates of the family name: the static grant does
    // not answer it, so the holder decides again before anything is
    // presented.
    let updates = vec![ClaimRequest {
        subscription: sid_core::models::ClaimSubscription::Required,
        ..ClaimRequest::optional("family_name", ClaimType::Data)
    }];
    assert!(matches!(
        oauth
            .authorize_with(
                &client,
                &issuer,
                &session,
                request_for("s-6", updates).await,
                false
            )
            .await
            .unwrap(),
        crate::oauth::authorization::Authorized::ConsentOwed(_)
    ));
    // A narrower repeat within the approval (only the family name again) is
    // presented without a review: the given name disclosed before is no
    // reason to review again, and only the family name is opened.
    present_held(
        oauth
            .authorize_with(
                &client,
                &issuer,
                &session,
                request_for("s-8", family.clone()).await,
                false,
            )
            .await
            .unwrap(),
        session.clone(),
    )
    .await;
    assert_eq!(
        presented.opened.lock().unwrap().last().unwrap(),
        &vec![("family_name".to_owned(), "Prudnikov".to_owned())]
    );
    // The same repeat naming the answer the site holds. Where the owner's
    // approved answer is exactly that one, the code is issued at once: the
    // holder's client is asked for no opening and the proof is told the
    // site's condition, to refer to it. Where it is another one, the entry
    // asks the holder's client as before. Bug prevented: values opened and
    // sent again for an answer the site already holds, or a reference made
    // for an answer it does not.
    let held_copy = {
        let salt = [5u8; 32];
        let leaf = sid_crypto::profile_tree::field_leaf("v1", "family_name", &salt, b"Prudnikov");
        let tree = sid_fed::test_support::Tree::new(&[leaf, [1; 32]]);
        let mut disclosed_fields = serde_json::Map::new();
        disclosed_fields.insert(
            "family_name".into(),
            sid_fed::test_support::disclosed(&tree, "v1", "Prudnikov", &salt, 0, &leaf),
        );
        sid_fed::held_disclosure::HeldAnswer {
            source: None,
            binding: Uuid::now_v7(),
            revision: 1,
            complete: false,
            root: tree.root(),
            answered: Vec::new(),
            declined: Vec::new(),
            disclosed_fields,
            attestations: serde_json::Map::new(),
            confirmations: serde_json::Map::new(),
        }
    };
    let (condition, holding) = request_holding(
        client.clone(),
        "s-8h",
        family.clone(),
        Some(held_copy.clone()),
    )
    .await;
    let condition = condition.expect("the site names the answer it holds");
    *presented.holds.lock().unwrap() = Some(condition);
    let opened_before = presented.opened.lock().unwrap().len();
    let answered = oauth
        .authorize_with(&client, &issuer, &session, holding, false)
        .await
        .unwrap();
    let crate::oauth::authorization::Authorized::Code(issued) = answered else {
        panic!("a matching answer is issued at once");
    };
    // The code keeps the issuing site's enrollment beside the presentation:
    // a recipient with no connection to this organization reads its status
    // where the site publishes. Bug prevented: the issuer-site claim never
    // emitted on a direct entry.
    let Some(sid_proto::sid::v1::o_auth2_authorize_response::Result::AuthorizationCode(raw)) =
        issued.result
    else {
        panic!("an authorization code");
    };
    let stored = i
        .storage
        .get_auth_code_by_hash(&<sha2::Sha256 as sha2::Digest>::digest(raw.as_bytes()))
        .await
        .unwrap()
        .expect("the stored code");
    assert!(stored.presentation.is_some(), "the presentation");
    assert_eq!(
        stored.issuer_site,
        i.storage.site_enrollment().await.unwrap(),
        "the issuing site's enrollment"
    );
    assert!(stored.issuer_site.is_some());
    assert_eq!(
        presented.referenced.lock().unwrap().last().unwrap(),
        &Some(condition)
    );
    assert_eq!(
        presented.opened.lock().unwrap()[opened_before..],
        [Vec::<(String, String)>::new()],
        "no value opened for the reference"
    );
    let (_, other) = request_holding(client.clone(), "s-8o", family.clone(), Some(held_copy)).await;
    *presented.holds.lock().unwrap() = Some([0; 32]);
    present_held(
        oauth
            .authorize_with(&client, &issuer, &session, other, false)
            .await
            .unwrap(),
        session.clone(),
    )
    .await;
    assert_eq!(
        presented.opened.lock().unwrap().last().unwrap(),
        &vec![("family_name".to_owned(), "Prudnikov".to_owned())]
    );
    *presented.holds.lock().unwrap() = None;
    assert_eq!(
        presented
            .asked
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .as_ref()
            .unwrap()
            .0,
        vec![("family_name".to_owned(), "Prudnikov".to_owned())]
    );

    // A required verification: this source's evidence owner signs the
    // confirmation, so the holder is asked to decide it; until then nothing
    // is granted, presented or allocated, the consent and the disclosure
    // held before stay as they were, and the family name is still presented
    // as its value without a new review.
    let before = i
        .storage
        .get_consent_by_client(profile.id, &client.client_id)
        .await
        .unwrap()
        .unwrap();
    let count = presented.asked.lock().unwrap().len();
    let verified = vec![ClaimRequest::required(
        "family_name",
        ClaimType::Attestation,
    )];
    assert!(matches!(
        oauth
            .authorize_with(
                &client,
                &issuer,
                &session,
                request_for("s-9", verified).await,
                false,
            )
            .await
            .unwrap(),
        crate::oauth::authorization::Authorized::ConsentOwed(_)
    ));
    let unchanged = |after: sid_core::models::ConsentRecord| after.same_state(&before);
    assert!(unchanged(
        i.storage
            .get_consent_by_client(profile.id, &client.client_id)
            .await
            .unwrap()
            .unwrap()
    ));
    assert_eq!(presented.asked.lock().unwrap().len(), count);
    assert_eq!(bindings(profile.id).await, 1);
    present_held(
        oauth
            .authorize_with(
                &client,
                &issuer,
                &session,
                request_for("s-10", family.clone()).await,
                false,
            )
            .await
            .unwrap(),
        session.clone(),
    )
    .await;
    assert_eq!(
        presented
            .asked
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .as_ref()
            .unwrap()
            .0,
        vec![("family_name".to_owned(), "Prudnikov".to_owned())],
        "the value held before, as a value"
    );
    // An optional verification of a field whose verification the snapshot
    // does not state is neither answered nor offered: the value grant held
    // for the same field does not answer it, and with no verification known
    // there is nothing for the holder to decide, so no consent is owed for
    // it and nothing about it is presented.
    let count = presented.asked.lock().unwrap().len();
    let optional = vec![ClaimRequest::optional(
        "family_name",
        ClaimType::Attestation,
    )];
    assert!(!matches!(
        oauth
            .authorize_with(
                &client,
                &issuer,
                &session,
                request_for("s-11", optional).await,
                false
            )
            .await
            .unwrap(),
        crate::oauth::authorization::Authorized::ConsentOwed(_)
    ));
    // The entry goes on under the held grants; the one presentation asks
    // nothing of the verification.
    let asked = presented.asked.lock().unwrap()[count..].to_vec();
    assert_eq!(asked.len(), 1);
    assert!(asked[0].as_ref().unwrap().0.is_empty(), "{asked:?}");
    assert!(unchanged(
        i.storage
            .get_consent_by_client(profile.id, &client.client_id)
            .await
            .unwrap()
            .unwrap()
    ));
    // An entry by identity alone asked to consent again: the holder approves
    // the client, which replaces nothing the recipient holds. The proof
    // carries no disclosure and the same approved revision.
    let approved_before = presented.approved.lock().unwrap().last().cloned().flatten();
    assert!(approved_before.is_some());
    let held = owed(
        oauth
            .authorize_with(
                &client,
                &issuer,
                &session,
                request_for("s-12", vec![]).await,
                true,
            )
            .await
            .unwrap(),
    );
    assert_eq!(held.site_request.as_deref(), Some(&[][..]));
    assert!(held.claim_requests.is_empty());
    let id = oauth.hold_for_consent(&held).await.unwrap();
    decide(id, session.clone(), approve(vec![])).await.unwrap();
    oauth
        .continue_operation(&sign_in, &issuer, Some(session.clone()), id)
        .await
        .unwrap();
    assert_eq!(presented.asked.lock().unwrap().last().unwrap(), &None);
    assert_eq!(
        presented.approved.lock().unwrap().last().cloned().flatten(),
        approved_before,
        "identity alone replaces no disclosure"
    );
    // That consent kept the client's grants: the next request for the
    // given name is presented from them, with no review.
    present_held(
        oauth
            .authorize_with(&client, &issuer, &session, request("s-12b").await, false)
            .await
            .unwrap(),
        session.clone(),
    )
    .await;

    // The holder refuses the optional family name on a review: the
    // replacement is committed one revision on, and the proof tells the
    // site the refusal apart from a missing value.
    let family = vec![ClaimRequest::optional("family_name", ClaimType::Data)];
    let held = owed(
        oauth
            .authorize_with(
                &client,
                &issuer,
                &session,
                request_for("s-13", family).await,
                true,
            )
            .await
            .unwrap(),
    );
    let id = oauth.hold_for_consent(&held).await.unwrap();
    let choices = held
        .claim_requests
        .iter()
        .map(|r| {
            let sharing = if r.claim_name == "family_name" {
                ClaimSharing::None
            } else {
                ClaimSharing::Static
            };
            (r.claim_name.clone(), sharing)
        })
        .collect();
    decide(
        id,
        session.clone(),
        crate::oauth::consent::SubmittedDecision::Approve {
            choices,
            presented: Vec::new(),
            attested: Vec::new(),
            link_invitation: false,
        },
    )
    .await
    .unwrap();
    oauth
        .continue_operation(&sign_in, &issuer, Some(session.clone()), id)
        .await
        .unwrap();
    assert_eq!(
        presented.declined.lock().unwrap().last().unwrap(),
        &["family_name".to_owned()]
    );
    assert_eq!(
        presented
            .approved
            .lock()
            .unwrap()
            .last()
            .cloned()
            .flatten()
            .unwrap()
            .0,
        approved_before.unwrap().0 + 1
    );

    // Another application Y of the same organization asks, after an edit,
    // for a middle name. The review replaces the organization's whole
    // disclosure: Y's claim, then the family name refused and the given
    // name shared for X, with the edited value. Y is granted only its own
    // claim and presented only that; the replacement commits one revision
    // on, and X's next entry presents the given name of that revision.
    // Y is its own application of the organization.
    let app = i.storage.get_application(client.application_id).await;
    let app_y = sid_core::models::Application {
        id: sid_core::models::ApplicationId::generate(),
        name: "Site B, Y".into(),
        ..app.unwrap().unwrap()
    };
    let mut y = client.clone();
    y.client_id = format!("{}-y", client.client_id);
    y.application_id = app_y.id;
    i.storage
        .create_application(
            &app_y,
            Some(&y),
            None,
            AuditEntry::system("test", "client y").into(),
        )
        .await
        .unwrap();
    i.storage
        .set_resource_access(
            &sid_core::models::ResourceAccess {
                client_id: y.client_id.clone(),
                resource_id: client.default_resource.unwrap(),
                scopes: vec![],
                created_at: jiff::Timestamp::now(),
            },
            AuditEntry::system("test", "access y").into(),
        )
        .await
        .unwrap();
    let mut edited = i.storage.get_profile(profile.id).await.unwrap().unwrap();
    edited.given_name = Some("Vasilii".into());
    edited.middle_name = Some("Petrovich".into());
    i.storage
        .update_profile(&edited, AuditEntry::system("test", "edit").into())
        .await
        .unwrap();
    let revision_before_y = presented
        .approved
        .lock()
        .unwrap()
        .last()
        .cloned()
        .flatten()
        .unwrap()
        .0;
    let held = owed(
        oauth
            .authorize_with(
                &y,
                &issuer,
                &session,
                request_of(
                    y.clone(),
                    "s-14",
                    vec![ClaimRequest::optional("middle_name", ClaimType::Data)],
                )
                .await,
                false,
            )
            .await
            .unwrap(),
    );
    let id = oauth.hold_for_consent(&held).await.unwrap();
    let review = oauth
        .review_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            id,
        )
        .await
        .unwrap();
    let reviewed: Vec<&str> = review
        .requests
        .iter()
        .map(|r| r.claim_name.as_str())
        .collect();
    assert_eq!(reviewed, ["middle_name", "family_name", "given_name"]);
    assert_eq!(
        review.shown[2].1.as_ref().map(|v| v.value.as_str()),
        Some("Vasilii")
    );
    oauth
        .submit_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            crate::oauth::consent::Submission {
                operation: id,
                revision: review.operation.revision,
                csrf: review.csrf.to_vec(),
                decision: client_opened(
                    &review,
                    approve(vec![
                        ("middle_name", ClaimSharing::Static),
                        ("family_name", ClaimSharing::None),
                        ("given_name", ClaimSharing::Static),
                    ]),
                ),
            },
        )
        .await
        .unwrap();
    oauth
        .continue_operation(&sign_in, &issuer, Some(session.clone()), id)
        .await
        .unwrap();
    assert_eq!(
        presented
            .asked
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .as_ref()
            .unwrap()
            .0,
        [("middle_name".to_owned(), "Petrovich".to_owned())],
        "Y is presented only what it asked for"
    );
    // Y's request names only its own claim: no whole transfer for B.
    assert_eq!(
        presented.requested.lock().unwrap().last().unwrap(),
        &["middle_name".to_owned()]
    );
    let (y_revision, y_sealed) = presented
        .approved
        .lock()
        .unwrap()
        .last()
        .cloned()
        .flatten()
        .unwrap();
    assert_eq!(y_revision, revision_before_y + 1);
    let y_sealed = String::from_utf8(y_sealed).unwrap();
    assert!(
        y_sealed.ends_with("!family_name;middle_name;given_name;"),
        "{y_sealed}"
    );
    let y_consent = i
        .storage
        .get_consent_by_client(profile.id, &y.client_id)
        .await
        .unwrap()
        .unwrap();
    let y_granted: Vec<&str> = y_consent
        .grants
        .iter()
        .map(|g| g.claim_name.as_str())
        .collect();
    assert_eq!(y_granted, ["middle_name"], "no grant of X's claims to Y");
    // X's next entry: the disclosure of Y's review, with the edited name,
    // presented by the holder's page from that revision's openings.
    present_held(
        oauth
            .authorize_with(&client, &issuer, &session, request("s-15").await, false)
            .await
            .unwrap(),
        session.clone(),
    )
    .await;
    assert_eq!(
        presented.opened.lock().unwrap().last().unwrap(),
        &vec![("given_name".to_owned(), "Vasilii".to_owned())]
    );
    let (x_revision, x_sealed) = presented
        .approved
        .lock()
        .unwrap()
        .last()
        .cloned()
        .flatten()
        .unwrap();
    assert_eq!(x_revision, y_revision);
    assert_eq!(
        presented.requested.lock().unwrap().last().unwrap(),
        &["given_name".to_owned()]
    );
    assert!(
        String::from_utf8(x_sealed)
            .unwrap()
            .contains("given_name=Vasilii")
    );

    // Y's review asked for again refuses the given name in a whole
    // replacement. X's consent still grants it, but the organization's
    // latest disclosure no longer shares it: X's next entry asking for it
    // as optional tells the site it is declined, with no page, and one asking
    // for it as required is reviewed whole. Bug prevented: X's entries
    // failing for good because the presentation still demanded the refused
    // value, or the site never told of the refusal.
    let held = owed(
        oauth
            .authorize_with(
                &y,
                &issuer,
                &session,
                request_of(
                    y.clone(),
                    "s-16",
                    vec![ClaimRequest::optional("middle_name", ClaimType::Data)],
                )
                .await,
                true,
            )
            .await
            .unwrap(),
    );
    let id = oauth.hold_for_consent(&held).await.unwrap();
    let review = oauth
        .review_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            id,
        )
        .await
        .unwrap();
    oauth
        .submit_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            crate::oauth::consent::Submission {
                operation: id,
                revision: review.operation.revision,
                csrf: review.csrf.to_vec(),
                decision: client_opened(
                    &review,
                    approve(vec![
                        ("middle_name", ClaimSharing::Static),
                        ("family_name", ClaimSharing::None),
                        ("given_name", ClaimSharing::None),
                    ]),
                ),
            },
        )
        .await
        .unwrap();
    oauth
        .continue_operation(&sign_in, &issuer, Some(session.clone()), id)
        .await
        .unwrap();
    let refused = oauth
        .authorize_with(
            &client,
            &issuer,
            &session,
            request_for(
                "s-17",
                vec![ClaimRequest::optional("given_name", ClaimType::Data)],
            )
            .await,
            false,
        )
        .await
        .unwrap();
    assert!(matches!(
        refused,
        crate::oauth::authorization::Authorized::Code(_)
    ));
    assert_eq!(
        presented.opened.lock().unwrap().last().unwrap(),
        &Vec::<(String, String)>::new(),
        "the refused value is not presented"
    );
    assert_eq!(
        presented.declined.lock().unwrap().last().unwrap(),
        &["given_name".to_owned()]
    );
    let held = owed(
        oauth
            .authorize_with(&client, &issuer, &session, request("s-18").await, false)
            .await
            .unwrap(),
    );
    assert!(
        held.claim_requests
            .iter()
            .any(|r| r.claim_name == "given_name"),
        "a required value the latest disclosure refuses is reviewed again"
    );
    let presented_count = presented.asked.lock().unwrap().len();

    // A required value the holder does not have: the review offers no way
    // to approve it, the holder can only decline, and the site gets
    // access_denied with no Binding made.
    let (lacking, session) = holder("lacking", None).await;
    let held = owed(
        oauth
            .authorize_with(&client, &issuer, &session, request("s-4").await, false)
            .await
            .unwrap(),
    );
    let id = oauth.hold_for_consent(&held).await.unwrap();
    for approval in [
        vec![],
        vec![("given_name", ClaimSharing::None)],
        vec![("given_name", ClaimSharing::Static)],
    ] {
        assert!(matches!(
            decide(id, session.clone(), approve(approval)).await,
            Err(crate::oauth::consent::ConsentError::Choice(_))
        ));
    }
    decide(
        id,
        session.clone(),
        crate::oauth::consent::SubmittedDecision::Deny,
    )
    .await
    .unwrap();
    let denied = oauth
        .continue_operation(&sign_in, &issuer, Some(session), id)
        .await
        .unwrap();
    assert!(matches!(
        denied.outcome,
        crate::oauth::authorization::BrowserAuthorization::Denied
    ));
    assert_eq!(bindings(lacking.id).await, 0);
    assert_eq!(presented.asked.lock().unwrap().len(), presented_count);

    // A voluntary claim reviewed without a value stays absent in the
    // approved revision: once the source holds a value, the unchanged
    // request is answered at once without it, and only a review asked for
    // again shows it (consent-flow.md: a field reviewed as absent remains
    // omitted for an ordinary repeat).
    let (ann, session) = holder("absent", Some("Ann")).await;
    let both = vec![
        ClaimRequest::required("given_name", ClaimType::Data),
        ClaimRequest::optional("family_name", ClaimType::Data),
    ];
    let held = owed(
        oauth
            .authorize_with(
                &client,
                &issuer,
                &session,
                request_for("s-20", both.clone()).await,
                false,
            )
            .await
            .unwrap(),
    );
    let id = oauth.hold_for_consent(&held).await.unwrap();
    decide(
        id,
        session.clone(),
        approve(vec![
            ("given_name", ClaimSharing::Static),
            ("family_name", ClaimSharing::None),
        ]),
    )
    .await
    .unwrap();
    oauth
        .continue_operation(&sign_in, &issuer, Some(session.clone()), id)
        .await
        .unwrap();
    let (_, sealed) = presented
        .approved
        .lock()
        .unwrap()
        .last()
        .cloned()
        .flatten()
        .unwrap();
    assert!(
        String::from_utf8(sealed).unwrap().contains("?family_name;"),
        "the absence is part of the approved revision"
    );
    let ann_only = Some((
        vec![("given_name".to_owned(), "Ann".to_owned())],
        vec![("given_name".to_owned(), "Ann".to_owned())],
    ));
    assert_eq!(presented.asked.lock().unwrap().last().unwrap(), &ann_only);

    let mut named = i.storage.get_profile(ann.id).await.unwrap().unwrap();
    named.family_name = Some("Lee".into());
    i.storage
        .update_profile(&named, AuditEntry::system("test", "family name").into())
        .await
        .unwrap();
    // No new review for the unchanged request: the held disclosure is
    // presented as approved.
    present_held(
        oauth
            .authorize_with(
                &client,
                &issuer,
                &session,
                request_for("s-21", both.clone()).await,
                false,
            )
            .await
            .unwrap(),
        session.clone(),
    )
    .await;
    assert_eq!(
        presented.asked.lock().unwrap().last().unwrap(),
        &ann_only,
        "the value added since is not presented"
    );
    assert_eq!(
        presented.opened.lock().unwrap().last().unwrap(),
        &vec![("given_name".to_owned(), "Ann".to_owned())],
        "nor opened"
    );
    // The same claim asked under other conditions (still optional, now with
    // updates required) is a changed request: the recorded absence does not
    // answer it, so the holder reviews it.
    let subscribed = vec![
        ClaimRequest::required("given_name", ClaimType::Data),
        ClaimRequest {
            subscription: sid_core::models::ClaimSubscription::Required,
            ..ClaimRequest::optional("family_name", ClaimType::Data)
        },
    ];
    assert!(
        matches!(
            oauth
                .authorize_with(
                    &client,
                    &issuer,
                    &session,
                    request_for("s-21b", subscribed).await,
                    false,
                )
                .await
                .unwrap(),
            crate::oauth::authorization::Authorized::ConsentOwed(_)
        ),
        "changed conditions are reviewed"
    );
    let held = owed(
        oauth
            .authorize_with(
                &client,
                &issuer,
                &session,
                request_for("s-22", both.clone()).await,
                true,
            )
            .await
            .unwrap(),
    );
    let id = oauth.hold_for_consent(&held).await.unwrap();
    let review = oauth
        .review_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            id,
        )
        .await
        .unwrap();
    assert!(
        review
            .shown
            .iter()
            .any(|(name, value)| name == "family_name"
                && value.as_ref().map(|v| v.value.as_str()) == Some("Lee")),
        "a review asked for shows the value: {:?}",
        review.shown
    );

    // A required confirmation of the email without its value, the holder's
    // primary address confirmed by a code its mailbox returned: the review
    // places the field by its commitment and path alone, never the
    // address; a place other than the review's is refused; the approval
    // with the place as the holder's client checked it continues into a
    // proof given that place and told the claim is verified, with no value
    // opened for it. Bug prevented: an address reaching a page that does not
    // share it, a substituted path presented, or a confirmation presented
    // without the source told to sign it.
    let confirmed_at = jiff::Timestamp::now();
    i.storage
        .create_profile_email(
            &sid_core::models::ProfileEmail {
                id: sid_core::models::ProfileEmailId::new(),
                profile_id: ann.id,
                email: "ann@sid.example.com".into(),
                label: sid_core::models::EmailLabel::default(),
                custom_label: None,
                is_primary: true,
                verified: true,
                verified_at: Some(confirmed_at),
                code_confirmed_at: Some(confirmed_at),
                created_at: confirmed_at,
                updated_at: confirmed_at,
            },
            AuditEntry::system("test", "confirmed email").into(),
        )
        .await
        .unwrap();
    let alone = vec![ClaimRequest::required("email", ClaimType::Attestation)];
    let held = owed(
        oauth
            .authorize_with(
                &client,
                &issuer,
                &session,
                request_for("s-23", alone).await,
                false,
            )
            .await
            .unwrap(),
    );
    let id = oauth.hold_for_consent(&held).await.unwrap();
    // The source marks the value verified but holds no confirmation event of
    // it: the confirmation is unavailable, placed nowhere and not offered,
    // which is no refusal. Bug prevented: a confirmation offered on the
    // review that only the source's seal finds unprovable, answered stale
    // on every repeat.
    presented.unconfirmed.lock().unwrap().push("email".into());
    let unprovable = oauth
        .review_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            id,
        )
        .await
        .unwrap();
    assert!(
        !unprovable
            .presentable
            .iter()
            .flat_map(|p| &p.inclusions)
            .any(|i| i.name == "email"),
        "no place for a confirmation the source cannot prove, so no sharing of it is offered"
    );
    assert_eq!(unprovable.unavailable, ["email"]);
    // The values shown stay the Profile's own: the commit rereads the same
    // review, and a later decision is not stale for it.
    assert_eq!(
        unprovable.shown,
        oauth
            .review_consent(
                &sign_in,
                &issuer,
                Some(&session),
                crate::oauth::consent::Interaction::InProcess,
                id,
            )
            .await
            .unwrap()
            .shown
    );
    presented.unconfirmed.lock().unwrap().clear();
    let review = oauth
        .review_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            id,
        )
        .await
        .unwrap();
    let placed = review.presentable.clone().unwrap();
    assert!(
        !placed.openings.iter().any(|o| o.name == "email"),
        "no value opened for a confirmation alone"
    );
    let inclusion = placed
        .inclusions
        .iter()
        .find(|i| i.name == "email")
        .unwrap()
        .clone();
    let (_, source) = presented.version(session.profile_id).await;
    assert_eq!(fake_root(&source), placed.root, "the version reviewed");
    let opening = fake_openings(&source, None)
        .into_iter()
        .find(|o| o.name == "email")
        .unwrap();
    assert_eq!(
        inclusion.commitment,
        sid_crypto::profile_tree::field_leaf(
            &opening.schema_version,
            &opening.name,
            &opening.salt,
            &opening.value
        )
    );
    assert_eq!(
        (inclusion.leaf_index, &inclusion.siblings),
        (opening.leaf_index, &opening.siblings)
    );
    let choices: Vec<(String, ClaimSharing)> = review
        .shown
        .iter()
        .map(|(name, value)| {
            let sharing = if value.is_some() {
                ClaimSharing::Static
            } else {
                ClaimSharing::None
            };
            (name.clone(), sharing)
        })
        .collect();
    let mut substituted = inclusion.clone();
    substituted.siblings[0] = [9; 32];
    let forged = oauth
        .submit_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            crate::oauth::consent::Submission {
                operation: id,
                revision: review.operation.revision,
                csrf: review.csrf.to_vec(),
                decision: crate::oauth::consent::SubmittedDecision::Approve {
                    choices: choices.clone(),
                    presented: placed
                        .openings
                        .iter()
                        .filter(|o| {
                            choices
                                .iter()
                                .any(|(n, s)| *n == o.name && *s != ClaimSharing::None)
                        })
                        .cloned()
                        .collect(),
                    attested: vec![substituted],
                    link_invitation: false,
                },
            },
        )
        .await;
    assert!(
        matches!(
            forged,
            Err(crate::oauth::consent::ConsentError::Presentation(_))
        ),
        "a substituted path is refused"
    );
    let count = presented.attested.lock().unwrap().len();
    oauth
        .submit_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            crate::oauth::consent::Submission {
                operation: id,
                revision: review.operation.revision,
                csrf: review.csrf.to_vec(),
                decision: client_opened(
                    &review,
                    crate::oauth::consent::SubmittedDecision::Approve {
                        choices,
                        presented: Vec::new(),
                        attested: Vec::new(),
                        link_invitation: false,
                    },
                ),
            },
        )
        .await
        .unwrap();
    oauth
        .continue_operation(&sign_in, &issuer, Some(session.clone()), id)
        .await
        .unwrap();
    {
        let recorded = presented.attested.lock().unwrap();
        assert_eq!(recorded.len(), count + 1, "one proof made");
        assert_eq!(
            recorded.last().unwrap(),
            &(vec!["email".to_owned()], vec!["email".to_owned()])
        );
    }
    assert!(
        !presented
            .opened
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .iter()
            .any(|(name, _)| name == "email"),
        "the address is confirmed, not opened"
    );

    // A Profile whose former holder's approval ended with their access, at
    // revision 3: the next holder reviews exactly the site's request, over
    // that revision, and their approval commits revision 4. Bug prevented:
    // a review built on revision 0, which no commit accepts, or on what the
    // former holder decided.
    let (profile, session) = holder("next-holder", Some("Dmitry")).await;
    i.storage
        .import_binding_disclosure(
            &sid_core::models::binding_disclosure::BindingDisclosure::Ended(
                sid_core::models::binding_disclosure::EndedBindingDisclosure {
                    profile_id: profile.id,
                    recipient: sid_authn::subject::binding_scope(&client).unwrap(),
                    revision: 3,
                    ended_at: jiff::Timestamp::now(),
                },
            ),
            AuditEntry::system("test", "ended").into(),
        )
        .await
        .unwrap();
    let held = owed(
        oauth
            .authorize_with(&client, &issuer, &session, request("s-24").await, false)
            .await
            .unwrap(),
    );
    assert_eq!(held.claim_requests, claims);
    let id = oauth.hold_for_consent(&held).await.unwrap();
    decide(
        id,
        session.clone(),
        approve(vec![("given_name", ClaimSharing::Static)]),
    )
    .await
    .unwrap();
    oauth
        .continue_operation(&sign_in, &issuer, Some(session), id)
        .await
        .unwrap();
    let (revision, sealed) = presented
        .approved
        .lock()
        .unwrap()
        .last()
        .cloned()
        .flatten()
        .unwrap();
    assert_eq!(revision, 4);
    assert!(sealed.ends_with(b"\ngiven_name;"), "{sealed:?}");

    // Two clients of one recipient, in either order of first entry. The
    // holder's approval belongs to the Profile and the recipient: the second
    // client asks once whether it may sign the holder in, without the
    // fields, and then presents the same revision, whatever the Profile
    // holds by then. Refusing that client changes no disclosure. Bug
    // prevented: the second route reviewing the fields again and advancing
    // the revision.
    use crate::oauth::authorization::{Authorized, BrowserAuthorization};
    use sid_core::models::binding_disclosure::BindingDisclosure;
    let recipient = sid_authn::subject::binding_scope(&client).unwrap();
    let in_force = |profile: sid_core::models::ProfileId| {
        let (storage, recipient) = (i.storage.clone(), recipient.clone());
        async move {
            storage
                .binding_disclosure(profile, &recipient)
                .await
                .unwrap()
                .and_then(BindingDisclosure::into_approved)
                .map(|held| (held.revision, held.sealed))
                .expect("an approval in force")
        }
    };
    let ask = |client: &sid_core::models::OAuth2Client,
               session: &Session,
               state: String,
               claims: Vec<ClaimRequest>,
               prompted: bool| {
        let (oauth, issuer, request_of) = (&oauth, &issuer, &request_of);
        let (client, session) = (client.clone(), session.clone());
        async move {
            let request = request_of(client.clone(), &state, claims).await;
            oauth
                .authorize_with(&client, issuer, &session, request, prompted)
                .await
                .unwrap()
        }
    };
    // The holder's decision on `operation`, continued at the issuer.
    let decided = |operation: sid_core::models::AuthorizationOperation,
                   session: &Session,
                   decision: crate::oauth::consent::SubmittedDecision| {
        let (oauth, sign_in, issuer, decide) = (&oauth, &sign_in, &issuer, &decide);
        let session = session.clone();
        async move {
            let id = oauth.hold_for_consent(&operation).await.unwrap();
            decide(id, session.clone(), decision).await.unwrap();
            oauth
                .continue_operation(sign_in, issuer, Some(session), id)
                .await
        }
    };
    let given = || approve(vec![("given_name", ClaimSharing::Static)]);
    for (name, first, second) in [("first-then-y", &client, &y), ("y-then-first", &y, &client)] {
        let (mut profile, session) = holder(name, Some("Dmitry")).await;
        let held = owed(ask(first, &session, format!("{name}-1"), claims.clone(), false).await);
        assert_eq!(held.claim_requests, claims);
        decided(held, &session, given()).await.unwrap();
        let approved = in_force(profile.id).await;
        assert_eq!(approved.0, 1);
        profile = i.storage.get_profile(profile.id).await.unwrap().unwrap();
        profile.given_name = Some("Dima".into());
        i.storage
            .update_profile(&profile, AuditEntry::system("test", "edit").into())
            .await
            .unwrap();

        // The client alone is asked about; refused, it changes nothing.
        let held = owed(ask(second, &session, format!("{name}-2"), claims.clone(), false).await);
        assert!(held.claim_requests.is_empty(), "{name}: no field reviewed");
        assert_eq!(held.site_request.as_deref(), Some(claims.as_slice()));
        let refused = decided(
            held,
            &session,
            crate::oauth::consent::SubmittedDecision::Deny,
        )
        .await
        .unwrap();
        assert!(matches!(refused.outcome, BrowserAuthorization::Denied));
        assert_eq!(in_force(profile.id).await, approved);

        // Admitted, its entry presents the approved revision as it stands.
        let held = owed(ask(second, &session, format!("{name}-3"), claims.clone(), false).await);
        let continued = decided(held, &session, approve(vec![])).await.unwrap();
        let BrowserAuthorization::Consent { operation } = continued.outcome else {
            panic!("{name}: the held values come from the holder's page");
        };
        let answered = present_operation(operation, session.clone()).await;
        assert!(matches!(answered.outcome, BrowserAuthorization::Answer(_)));
        assert_eq!(
            presented.opened.lock().unwrap().last().unwrap(),
            &vec![("given_name".to_owned(), "Dmitry".to_owned())]
        );
        assert_eq!(in_force(profile.id).await, approved, "{name}: no revision");
        assert_eq!(bindings(profile.id).await, 1);
        let admitted = i
            .storage
            .get_consent_by_client(profile.id, &second.client_id)
            .await
            .unwrap()
            .unwrap();
        assert!(admitted.grants.is_empty(), "{name}: no grant of another's");

        // Both decisions stand now: no page asks anything of either client.
        for (client, state) in [(second, "4"), (first, "5")] {
            let state = format!("{name}-{state}");
            let entry = ask(client, &session, state, claims.clone(), false).await;
            present_held(entry, session.clone()).await;
            assert_eq!(in_force(profile.id).await, approved);
        }

        // Asked to consent again, the second client reviews the whole
        // disclosure; its replacement is what the first presents next.
        let held = owed(ask(second, &session, format!("{name}-6"), claims.clone(), true).await);
        assert_eq!(held.claim_requests, claims);
        decided(held, &session, given()).await.unwrap();
        assert_eq!(in_force(profile.id).await.0, 2);
        let entry = ask(first, &session, format!("{name}-7"), claims.clone(), false).await;
        present_held(entry, session.clone()).await;
        assert_eq!(
            presented.opened.lock().unwrap().last().unwrap(),
            &vec![("given_name".to_owned(), "Dima".to_owned())]
        );
    }

    // Both clients' first entries reviewed at once: one approval commits,
    // the other is stale, and its client's next entry reuses that revision.
    let (profile, session) = holder("at-once", Some("Dmitry")).await;
    let mut reviewed = Vec::new();
    for (client, state) in [(&client, "at-once-1"), (&y, "at-once-2")] {
        let held = owed(ask(client, &session, state.into(), claims.clone(), false).await);
        let id = oauth.hold_for_consent(&held).await.unwrap();
        let review = oauth
            .review_consent(
                &sign_in,
                &issuer,
                Some(&session),
                crate::oauth::consent::Interaction::InProcess,
                id,
            )
            .await
            .unwrap();
        reviewed.push(review);
    }
    let submit = |review: &crate::oauth::consent::ConsentReview, decision| {
        let decision = client_opened(review, decision);
        oauth.submit_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            crate::oauth::consent::Submission {
                operation: review.operation.id,
                revision: review.operation.revision,
                csrf: review.csrf.to_vec(),
                decision,
            },
        )
    };
    submit(&reviewed[0], given()).await.unwrap();
    assert!(matches!(
        submit(&reviewed[1], given()).await,
        Err(crate::oauth::consent::ConsentError::Stale)
    ));
    let approved = in_force(profile.id).await;
    assert_eq!(approved.0, 1);
    let held = owed(ask(&y, &session, "at-once-3".into(), claims.clone(), false).await);
    assert!(held.claim_requests.is_empty());

    // The page of the second client is bound to the revision it stands on:
    // one replaced before the decision makes it stale, and one replaced
    // after it so that it no longer answers the site's required claim issues
    // no code. Bug prevented: a delayed admission presenting an approval the
    // holder has since narrowed.
    let id = oauth.hold_for_consent(&held).await.unwrap();
    let review = oauth
        .review_consent(
            &sign_in,
            &issuer,
            Some(&session),
            crate::oauth::consent::Interaction::InProcess,
            id,
        )
        .await
        .unwrap();
    assert!(review.requests.is_empty() && review.shown.is_empty());
    assert!(review.presentable.is_none(), "nothing to choose");
    // What the client receives once admitted is shown, not asked again.
    // Bug prevented: a page saying no details are given before they are.
    let given_before = review.presentation.as_ref().expect("the approved details");
    assert_eq!(given_before.revision, 1);
    assert_eq!(given_before.shared.len(), 1);
    assert_eq!(given_before.shared[0].name, "given_name");
    assert_eq!(given_before.shared[0].value, b"Dmitry");
    let again = owed(ask(&client, &session, "at-once-4".into(), claims.clone(), true).await);
    decided(again, &session, given()).await.unwrap();
    assert!(matches!(
        submit(&review, approve(vec![])).await,
        Err(crate::oauth::consent::ConsentError::Stale)
    ));
    decide(id, session.clone(), approve(vec![])).await.unwrap();
    let optional = vec![ClaimRequest::optional("given_name", ClaimType::Data)];
    let narrowed = owed(ask(&client, &session, "at-once-5".into(), optional, true).await);
    decided(
        narrowed,
        &session,
        approve(vec![("given_name", ClaimSharing::None)]),
    )
    .await
    .unwrap();
    assert!(matches!(
        oauth
            .continue_operation(&sign_in, &issuer, Some(session.clone()), id)
            .await
            .map(|_| ()),
        Err(crate::oauth::authorization::AuthorizationError::NotWaiting)
    ));
    // That request is not answered any more: its whole review is owed.
    let entry = ask(&y, &session, "at-once-6".into(), claims.clone(), false).await;
    let Authorized::ConsentOwed(held) = entry else {
        panic!("an uncovered request is reviewed");
    };
    assert_eq!(held.claim_requests, claims);

    // An approval ended with its former holder answers neither client; the
    // next holder's one decision then answers both.
    let (profile, session) = holder("after-the-former", Some("Dmitry")).await;
    i.storage
        .import_binding_disclosure(
            &BindingDisclosure::Ended(
                sid_core::models::binding_disclosure::EndedBindingDisclosure {
                    profile_id: profile.id,
                    recipient: recipient.clone(),
                    revision: 9,
                    ended_at: jiff::Timestamp::now(),
                },
            ),
            AuditEntry::system("test", "ended").into(),
        )
        .await
        .unwrap();
    for (client, state) in [(&client, "ended-1"), (&y, "ended-2")] {
        let held = owed(ask(client, &session, state.into(), claims.clone(), false).await);
        assert_eq!(held.claim_requests, claims);
    }
    let held = owed(ask(&y, &session, "ended-3".into(), claims.clone(), false).await);
    decided(held, &session, given()).await.unwrap();
    assert_eq!(in_force(profile.id).await.0, 10);
    let held = owed(ask(&client, &session, "ended-4".into(), claims.clone(), false).await);
    assert!(held.claim_requests.is_empty());
}

// The host that provisions the installation enrolls its site without an
// administrator: its request answers the same key and mounts, holding the
// certificate checks it as an administrator's hold does and owes the
// platform the site's statements, and a repeat changes nothing. Bug
// prevented: a hosted site that could never take part in federation because
// only an administrator could ask for and hold its certificate.
#[tokio::test]
async fn the_provisioning_host_enrolls_the_site() {
    let i = installed().await;
    let request = i.site.provisioned_request().await.unwrap();
    assert_eq!(request, i.site.enrollment_request(&i.admin).await.unwrap());

    let other_key = sid_fed::test_support::site_public_key(sid_fed::test_support::OTHER_SITE_KEY);
    let own = i.organization.into_uuid();
    assert!(matches!(
        i.site
            .hold_provisioned(
                "tenant-runtime",
                enroll(own, site_id(), &other_key, &[i.mount.as_str()]),
                vec![],
            )
            .await,
        Err(FederationSiteError::AnotherKey)
    ));
    assert_eq!(i.storage.site_enrollment().await.unwrap(), None);

    let certificate = i.certificate(own, &[i.mount.as_str()]).await;
    let enrolled = i
        .site
        .hold_provisioned("tenant-runtime", certificate.clone(), vec![])
        .await
        .unwrap();
    assert_eq!(enrolled.site.into_uuid(), site_id());
    assert_eq!(enrolled.mounts, request.mounts);
    assert!(i.storage.site_enrollment().await.unwrap().is_some());
    assert_eq!(
        i.site
            .hold_provisioned("tenant-runtime", certificate, vec![])
            .await
            .unwrap(),
        enrolled
    );
}

// A certificate the provisioning host holds is audited with that host as its
// actor and the site's enrollment as its resource. Bug prevented: the host's
// name recorded as the resource under a generic system actor, so the audit
// neither named who held the certificate nor what was changed.
#[test]
fn the_provisioning_host_is_the_audited_actor() {
    let audit = provisioned_audit("tenant-runtime");
    assert_eq!(audit.actor_id, "tenant-runtime");
    assert_eq!(audit.actor_type, sid_core::models::ActorType::Machine);
    assert_eq!(audit.action, "federation_site.hold_enrollment");
    assert_eq!(audit.resource, "site_enrollment");
}

// Only this site's own enrollment is held: a certificate for another key,
// for another organization, listing an address this installation does not
// serve, or one no held platform authority issued is refused and nothing is
// held. Only an administrator asks or holds. Bug prevented: an installation
// signing as a site it is not, or stating admissions for an address that
// leads elsewhere.
#[tokio::test]
async fn only_this_sites_own_enrollment_is_held() {
    let i = installed().await;
    let own = i.organization.into_uuid();
    let other_key = sid_fed::test_support::site_public_key(sid_fed::test_support::OTHER_SITE_KEY);
    let another_key = enroll(own, site_id(), &other_key, &[i.mount.as_str()]);
    assert!(matches!(
        i.site.hold(&i.admin, another_key, vec![]).await,
        Err(FederationSiteError::AnotherKey)
    ));
    let another_organization = i
        .certificate(sid_fed::test_support::ORGANIZATIONS[0], &[i.mount.as_str()])
        .await;
    assert!(matches!(
        i.site.hold(&i.admin, another_organization, vec![]).await,
        Err(FederationSiteError::AnotherOrganization)
    ));
    for elsewhere in [
        "https://b.sid.example.com/i/0123456789abcdef0123456789abcdef",
        "https://b.sid.example.com:8443",
        "https://c.sid.example.com",
    ] {
        let listed = i.certificate(own, &[i.mount.as_str(), elsewhere]).await;
        assert!(
            matches!(
                i.site.hold(&i.admin, listed, vec![]).await,
                Err(FederationSiteError::NotAnEntry(named)) if named == elsewhere
            ),
            "{elsewhere}"
        );
    }
    let garbage = i.site.hold(&i.admin, vec![0x30, 0x00], vec![]).await;
    assert!(matches!(garbage, Err(FederationSiteError::Refused(_))));
    assert_eq!(i.storage.site_enrollment().await.unwrap(), None);

    let now = jiff::Timestamp::now().as_second();
    let user = Caller::from_claims(&sid_authn::jwt::AccessTokenClaims {
        sub: i.admin.profile_id.to_string(),
        pid: Some(i.admin.profile_id.to_string()),
        iss: "https://sid.example.com".into(),
        aud: vec!["https://sid.example.com".into()],
        client_id: None,
        exp: now + 300,
        iat: now,
        auth_time: now,
        acr: "standard".into(),
        scope: "openid".into(),
        roles: String::new(),
        sid: Uuid::now_v7().to_string(),
        amr: vec!["pwd".into()],
        jti: Uuid::now_v7().to_string(),
        cnf: None,
        act: None,
        credential_kind: None,
    })
    .unwrap();
    assert!(matches!(
        i.site.enrollment_request(&user).await,
        Err(FederationSiteError::Caller(_))
    ));
    let certificate = i.certificate(own, &[i.mount.as_str()]).await;
    assert!(matches!(
        i.site.hold(&user, certificate, vec![]).await,
        Err(FederationSiteError::Caller(_))
    ));
    assert!(matches!(
        i.site
            .admission(&i.admin, &Mount::parse(&i.mount).unwrap())
            .await,
        Err(FederationSiteError::NotEnrolled)
    ));
}

// The site's statement repeats the stored login settings at the moment it
// is made (both switches, the whole set of admitted organizations in order,
// the revision), is accepted by another installation holding only the
// platform set, and is made only for an entry the certificate lists. After
// a change of the settings a new statement states the change; the earlier
// one still states the earlier revision. Bug prevented: a statement that
// admits an organization the settings do not, drops one they do, or hides
// that it is older than a later change.
#[tokio::test]
async fn the_statement_repeats_the_stored_settings() {
    let i = installed().await;
    let own = i.organization.into_uuid();
    let certificate = i.certificate(own, &[i.mount.as_str()]).await;
    i.site.hold(&i.admin, certificate, vec![]).await.unwrap();
    let mount = Mount::parse(&i.mount).unwrap();
    let (low, high) = {
        let mut pair = [OrgId::generate(), OrgId::generate()];
        pair.sort_unstable_by_key(|id| id.into_uuid());
        (pair[0], pair[1])
    };
    let mut held = None;
    let mut settle = async |sources: Vec<OrgId>, revision: u64| {
        let next = LoginSettings {
            allow_personal_profiles: false,
            allow_foreign_corporate_profiles: true,
            admitted_sources: sources.try_into().unwrap(),
            revision,
            ..LoginSettings::default()
        };
        assert!(
            i.storage
                .set_login_settings(
                    &next,
                    held.as_ref(),
                    AuditEntry::system("test", "settings").into()
                )
                .await
                .unwrap()
        );
        held = Some(next);
    };

    // Another installation: it holds the platform set and nothing of B.
    let elsewhere: Arc<dyn StorageBackend> = storage().await;
    let reader = Recipient::new(elsewhere, ClassicalVerdict);
    hold_platform(&reader, 1, &[]).await;
    let read = async |jws: &[u8]| {
        reader
            .accept_admission(jws, &StatusPolicy::default(), SystemTime::now())
            .await
            .unwrap()
            .admission
    };

    settle(vec![high, low], 1).await;
    let first = i.site.admission(&i.admin, &mount).await.unwrap();
    let stated = read(&first).await;
    assert_eq!(stated.recipient_org, own);
    assert_eq!(stated.site, site_id());
    assert_eq!(stated.mount, mount);
    assert_eq!(stated.revision, 1);
    assert!(!stated.allow_personal_profiles);
    assert!(stated.allow_foreign_corporate_profiles);
    assert_eq!(stated.admitted_sources, [low.into_uuid(), high.into_uuid()]);

    settle(vec![high], 2).await;
    let second = read(&i.site.admission(&i.admin, &mount).await.unwrap()).await;
    assert_eq!(second.revision, 2);
    assert!(!second.admits_source(low.into_uuid()));
    assert!(second.admits_source(high.into_uuid()));
    assert_eq!(read(&first).await.revision, 1);

    let unlisted = Mount::parse("https://b.sid.example.com/other").unwrap();
    assert!(matches!(
        i.site.admission(&i.admin, &unlisted).await,
        Err(FederationSiteError::NotAnEntry(_))
    ));
}

// A site whose certificate the platform withdrew is no site: it is not
// read as enrolled and signs no statement, under any status policy. Bug
// prevented: an installation that keeps stating its admissions as a member
// after the platform ended its membership.
#[tokio::test]
async fn a_withdrawn_site_states_nothing() {
    let i = installed().await;
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site.hold(&i.admin, certificate, vec![]).await.unwrap();
    let mount = Mount::parse(&i.mount).unwrap();
    i.site.admission(&i.admin, &mount).await.unwrap();

    hold_platform(i.recipient.as_ref(), 2, &[PARTICIPANT_SERIAL]).await;
    let relaxed = LoginSettings {
        status_policy: StatusPolicy {
            issuer: StatusRequirement::Offline(OfflineLimits::ANY),
            authorities: StatusRequirement::Offline(OfflineLimits::ANY),
        },
        revision: 1,
        ..LoginSettings::default()
    };
    assert!(
        i.storage
            .set_login_settings(
                &relaxed,
                None,
                AuditEntry::system("test", "settings").into()
            )
            .await
            .unwrap()
    );
    for refused in [
        i.site.enrolled(&i.admin).await.map(|_| ()),
        i.site.admission(&i.admin, &mount).await.map(|_| ()),
    ] {
        let refused = refused.unwrap_err();
        assert!(
            matches!(&refused, FederationSiteError::Refused(_)),
            "{refused:?}"
        );
        assert!(!refused.undecided());
    }
}

mod confirmed_invitation;
mod invitation;
mod publication;
mod served_domains;
