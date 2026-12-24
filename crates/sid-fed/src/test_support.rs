// SPDX-License-Identifier: AGPL-3.0-only
//! A development platform for tests of whatever receives Binding Passports:
//! a Root, one platform intermediate, an authority per organization of
//! [`ORGANIZATIONS`] and one holder key, all classical (ECDSA P-256). Its
//! certificates and revocation lists are fixed vectors written once by the
//! platform's own generator; nothing here issues or signs one. The holder
//! and the field signer sign live with their own leaf keys, so a test of a
//! recipient exercises the real verification and not a stand-in.

use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer;
use serde_json::json;
use sid_core::models::admitted_disclosure::SourceAuthority;
use sid_plugin::platform_ca::{PlatformCa, PlatformCaSet, PlatformCaState};
use uuid::Uuid;

use crate::binding_passport::{AssuranceLevel, Passport};
use crate::presentation::signing_input;

#[path = "fixtures/index.rs"]
mod fixtures;

pub use fixtures::{BINDINGS, ORGANIZATIONS};

const HOLDER: u8 = 4;

/// The serial every organization authority carries.
pub const ORGANIZATION_SERIAL: u32 = 3;

/// The serial every passport carries.
pub const PASSPORT_SERIAL: u32 = 9;

/// The Merkle root every passport states unless it names another.
const MERKLE_ROOT: [u8; 32] = [7; 32];

/// The leaf key of `seed` (a holder, a field signer or a site): the same
/// seed is the same key in every test and in the fixtures certifying it.
pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed.max(1); 32]).expect("a nonzero scalar")
}

/// The fixed certificate or list `name`.
pub fn fixture(name: &str) -> Vec<u8> {
    fixtures::find(name)
        .unwrap_or_else(|| panic!("no fixture {name}"))
        .to_vec()
}

fn epoch(at: SystemTime) -> i64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .expect("a time after the epoch")
        .as_secs() as i64
}

/// `serials` as the fixtures name them.
fn serials(serials: &[u32]) -> String {
    if serials.is_empty() {
        "none".into()
    } else {
        serials
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join("_")
    }
}

/// The platform intermediate.
fn intermediate() -> Vec<u8> {
    fixture("platform/intermediate")
}

/// The authority of organization `source` (one of [`ORGANIZATIONS`]) under
/// the platform intermediate.
pub fn organization_ca(source: Uuid) -> Vec<u8> {
    fixture(&format!("organization/{source}/ca"))
}

/// `source` as the source of an identity its authority of [`organization_ca`]
/// issued.
pub fn source_authority(source: Uuid) -> SourceAuthority {
    SourceAuthority {
        organization: source,
        certificate: crate::recipient::issuer_name(&organization_ca(source)),
    }
}

/// The platform's set at `revision`: the intermediate as generation 1,
/// active. It carries no status: see [`platform_crl`].
pub fn platform_cas(revision: u64) -> PlatformCaSet {
    let now = SystemTime::now();
    PlatformCaSet {
        revision,
        generations: vec![PlatformCa {
            generation: 1,
            certificate: intermediate(),
            state: PlatformCaState::Active,
            overlap_end: None,
        }],
        issued_at: epoch(now) - 60,
        next_update: epoch(now) + 3600,
    }
}

/// CRL number `number` of the intermediate, revoking the certificates it
/// issued whose serials are `revoked`.
pub fn platform_crl(number: u8, revoked: &[u32]) -> Vec<u8> {
    fixture(&format!("platform/crl-{number}-{}", serials(revoked)))
}

/// Have `recipient` hold the platform's set at `revision` and, read apart
/// as a recipient reads it, the intermediate's CRL numbered by that
/// revision, revoking `revoked`.
pub async fn hold_platform<V: crate::recipient::Verdict>(
    recipient: &crate::recipient::Recipient<V>,
    revision: u8,
    revoked: &[u32],
) {
    let set = platform_cas(u64::from(revision));
    recipient.record_platform_cas(&set).await.expect("the set");
    recipient
        .record_platform_ca_crl(&set.generations[0], &platform_crl(revision, revoked))
        .await
        .expect("the CRL");
}

/// The serial every participant certificate carries.
pub const PARTICIPANT_SERIAL: u32 = 11;

/// The seed of the site key an installation under test holds.
pub const SITE_KEY: u8 = 6;

/// The seed of another site's key.
pub const OTHER_SITE_KEY: u8 = 7;

/// The site key of `seed` as an installation stores it (PKCS #8 DER).
pub fn site_key(seed: u8) -> zeroize::Zeroizing<Vec<u8>> {
    use p256::pkcs8::EncodePrivateKey;
    zeroize::Zeroizing::new(
        key(seed)
            .to_pkcs8_der()
            .expect("a private key")
            .as_bytes()
            .to_vec(),
    )
}

/// The DER `SubjectPublicKeyInfo` of the site key of `seed`.
pub fn site_public_key(seed: u8) -> Vec<u8> {
    use p256::pkcs8::EncodePublicKey;
    key(seed)
        .verifying_key()
        .to_public_key_der()
        .expect("a public key")
        .into_vec()
}

/// The fixture name of a participant certificate of `site` of
/// `organization` certifying `public_key` and entered at `mounts`.
pub fn participant_name(
    organization: Uuid,
    site: Uuid,
    public_key: &[u8],
    mounts: &[&str],
) -> String {
    use sha2::{Digest, Sha256};
    let key = Sha256::digest(public_key);
    let mounts = Sha256::digest(mounts.join("\n").as_bytes());
    format!(
        "participant/{organization}/{site}/{}/{}",
        hex::encode(&key[..8]),
        hex::encode(&mounts[..8])
    )
}

/// The participant certificate the platform intermediate issued for site
/// `site` of `organization`, certifying `public_key` (DER
/// `SubjectPublicKeyInfo` of a site key of the fixtures) and entered at
/// `mounts`.
pub fn enroll(organization: Uuid, site: Uuid, public_key: &[u8], mounts: &[&str]) -> Vec<u8> {
    let name = participant_name(organization, site, public_key, mounts);
    fixtures::find(&name)
        .unwrap_or_else(|| {
            let seed = [SITE_KEY, OTHER_SITE_KEY]
                .into_iter()
                .find(|seed| site_public_key(*seed) == public_key);
            panic!("no fixture {name}: {organization} {site} key {seed:?} {mounts:?}")
        })
        .to_vec()
}

/// The statement of revision `revision` that site `site` of `organization`,
/// holding the key of `seed`, signed for its only entry `mount`: its first
/// admission switch on, the second off, no source organizations, good for
/// an hour around now, under its certificate for that key and entry.
pub fn site_statement(
    seed: u8,
    organization: Uuid,
    site: Uuid,
    mount: &str,
    revision: u64,
) -> Vec<u8> {
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs(),
    )
    .expect("a second count");
    let statement = crate::admission::Admission {
        recipient_org: organization,
        site,
        mount: crate::participant::Mount::parse(mount).expect("an entry"),
        revision,
        allow_personal_profiles: true,
        allow_foreign_corporate_profiles: false,
        admitted_sources: vec![],
        not_before: now - 3600,
        not_after: now + 3600,
        certificate: enroll(organization, site, &site_public_key(seed), &[mount]),
        chain: vec![],
    };
    let key = crate::site_key::SiteKey::read(&site_key(seed)).expect("a site key");
    crate::admission::sealed(&statement.payload(), |input| {
        Ok::<_, std::convert::Infallible>(key.sign(input))
    })
    .expect("a sealed statement")
}

/// List `number` of the authority of organization `source`, revoking the
/// passports whose serials are `revoked`.
pub fn organization_status(source: Uuid, number: u8, revoked: &[u32]) -> Vec<u8> {
    fixture(&format!(
        "organization/{source}/status-{number}-{}",
        serials(revoked)
    ))
}

/// A passport issued to the fixture's holder, with the chain above it.
#[derive(Debug, Clone)]
pub struct Issued {
    /// The passport certificate (DER).
    pub certificate: Vec<u8>,
    /// The certificates between it and the platform intermediate: the
    /// organization's authority for a Corporate passport, none for a
    /// Personal one.
    pub chain: Vec<Vec<u8>>,
    /// What the passport states.
    pub passport: Passport,
    /// The organization the holder's presentations are addressed to: the
    /// passport itself names no recipient.
    pub recipient: Uuid,
}

/// The fixture of `passport`, presented to `recipient`: one stating the
/// default root, or the root fixture the generator wrote for it.
fn issued(passport: Passport, recipient: Uuid) -> Issued {
    let binding = passport.binding_id;
    let issuer = match passport.source_org {
        None => "personal".to_owned(),
        Some(source) => format!("corporate/{source}"),
    };
    let name = if passport.merkle_root == MERKLE_ROOT {
        format!("passport/{issuer}/{binding}")
    } else {
        format!(
            "passport/{issuer}/{binding}/{}",
            hex::encode(passport.merkle_root)
        )
    };
    let chain = passport
        .source_org
        .map(organization_ca)
        .into_iter()
        .collect();
    Issued {
        certificate: fixture(&name),
        chain,
        passport,
        recipient,
    }
}

fn stated(source_org: Option<Uuid>, binding: Uuid) -> Passport {
    Passport {
        binding_id: binding,
        source_org,
        merkle_root: MERKLE_ROOT,
        assurance_level: AssuranceLevel::Loa2,
    }
}

/// A Personal passport of `binding` certifying the Profile root `root`,
/// presented to `recipient`.
pub fn personal_at(binding: Uuid, recipient: Uuid, root: [u8; 32]) -> Issued {
    let mut passport = stated(None, binding);
    passport.merkle_root = root;
    issued(passport, recipient)
}

/// A Profile tree over `leaves` (a power of two of them), built here as an
/// oracle for the verifier: RFC 6962 §2.1 leaf and inner-node hashing.
pub struct Tree {
    levels: Vec<Vec<[u8; 32]>>,
}

impl Tree {
    pub fn new(leaves: &[[u8; 32]]) -> Self {
        use sha2::{Digest, Sha256};
        let mut level: Vec<[u8; 32]> = leaves
            .iter()
            .map(|leaf| {
                Sha256::new()
                    .chain_update([0])
                    .chain_update(leaf)
                    .finalize()
                    .into()
            })
            .collect();
        let mut levels = vec![level.clone()];
        while level.len() > 1 {
            level = level
                .chunks(2)
                .map(|pair| {
                    Sha256::new()
                        .chain_update([1])
                        .chain_update(pair[0])
                        .chain_update(pair[1])
                        .finalize()
                        .into()
                })
                .collect();
            levels.push(level.clone());
        }
        Self { levels }
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels.last().expect("a tree has a root")[0]
    }

    /// The sibling hashes from the leaf at `index` up to the root.
    pub fn proof(&self, index: usize) -> Vec<[u8; 32]> {
        let mut index = index;
        let mut siblings = Vec::new();
        for level in &self.levels[..self.levels.len() - 1] {
            siblings.push(level[index ^ 1]);
            index >>= 1;
        }
        siblings
    }
}

/// The disclosure of the field `name` of `schema_version` holding `value`
/// under `salt`, committed by `leaf` at `index` of `tree`: the member a
/// presentation's `disclosed_fields` carries for it.
pub fn disclosed(
    tree: &Tree,
    schema_version: &str,
    value: &str,
    salt: &[u8; 32],
    index: usize,
    leaf: &[u8; 32],
) -> serde_json::Value {
    json!({
        "schema_version": schema_version,
        "value": value,
        "salt": format!("0x{}", hex::encode(salt)),
        "leaf_index": index,
        "hash": format!("0x{}", hex::encode(leaf)),
        "merkle_proof": tree
            .proof(index)
            .iter()
            .map(|sibling| format!("0x{}", hex::encode(sibling)))
            .collect::<Vec<_>>(),
    })
}

/// A Personal passport of `binding`, issued by the platform intermediate
/// itself and presented to `recipient`.
pub fn personal(binding: Uuid, recipient: Uuid) -> Issued {
    issued(stated(None, binding), recipient)
}

/// A Corporate passport of `binding`, issued by the authority of
/// organization `source` and presented to `recipient`.
pub fn corporate(source: Uuid, binding: Uuid, recipient: Uuid) -> Issued {
    issued(stated(Some(source), binding), recipient)
}

/// A Corporate passport of `binding` certifying the Profile root `root`,
/// presented to `recipient`.
pub fn corporate_at(source: Uuid, binding: Uuid, recipient: Uuid, root: [u8; 32]) -> Issued {
    let mut passport = stated(Some(source), binding);
    passport.merkle_root = root;
    issued(passport, recipient)
}

/// The field attestation purpose these tests assign in isolation: an arc of
/// the documentation enterprise number (RFC 5612) apart from every SID
/// purpose allocation, never a deployment's.
pub const ISOLATED_FIELD_PURPOSE: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.99.1");

/// The serial every field attestation signer carries.
pub const FIELD_SIGNER_SERIAL: u32 = 13;

const FIELD_SIGNER: u8 = 5;

/// The signer certificate of `source`'s field attestations under
/// `purpose`, with the chain above it to the platform intermediate: issued
/// by that intermediate for the platform, by the organization's authority
/// for an organization. The fixtures certify [`ISOLATED_FIELD_PURPOSE`] and
/// each other purpose a fixture names.
pub fn field_signer_under(
    source: crate::field_attestation::FieldSource,
    purpose: der::asn1::ObjectIdentifier,
) -> (Vec<u8>, Vec<Vec<u8>>) {
    let (owner, chain) = match source {
        crate::field_attestation::FieldSource::Platform => ("platform".to_owned(), Vec::new()),
        crate::field_attestation::FieldSource::Organization(organization) => (
            organization.to_string(),
            vec![organization_ca(organization)],
        ),
    };
    let name = if purpose == ISOLATED_FIELD_PURPOSE {
        format!("field-signer/{owner}")
    } else {
        format!("field-signer/{owner}/{purpose}")
    };
    (fixture(&name), chain)
}

/// The source evidence `attestation`, signed by the fixture's signer of its
/// source under [`ISOLATED_FIELD_PURPOSE`]: the member a presentation's
/// `attestations` carries for the field, with the commitment's path at
/// `index` of `tree` for a confirmation alone.
pub fn attested(
    attestation: &crate::field_attestation::FieldAttestation,
    alone: Option<(&Tree, usize)>,
) -> serde_json::Value {
    let (signer, chain) = field_signer_under(attestation.source, ISOLATED_FIELD_PURPOSE);
    attested_by(attestation, (&signer, &chain), alone)
}

/// The same evidence signed by the fixture's signer key with the
/// certificate `signer` and `chain` above it.
pub fn attested_by(
    attestation: &crate::field_attestation::FieldAttestation,
    (signer, chain): (&[u8], &[Vec<u8>]),
    alone: Option<(&Tree, usize)>,
) -> serde_json::Value {
    let protected = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"sid-field-attestation+jws"}"#);
    let encoded = URL_SAFE_NO_PAD.encode(attestation.encode());
    let signature: p256::ecdsa::Signature =
        key(FIELD_SIGNER).sign(&signing_input(&protected, &encoded));
    let x5c: Vec<String> = std::iter::once(signer)
        .chain(chain.iter().map(Vec::as_slice))
        .map(|der| STANDARD.encode(der))
        .collect();
    let mut entry = json!({
        "statement": {
            "payload": encoded,
            "signatures": [{
                "protected": protected,
                "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
            }]
        },
        "x5c": x5c,
    });
    if let Some((tree, index)) = alone {
        entry["leaf_index"] = json!(index);
        entry["merkle_proof"] = json!(
            tree.proof(index)
                .iter()
                .map(|sibling| format!("0x{}", hex::encode(sibling)))
                .collect::<Vec<_>>()
        );
    }
    entry
}

/// The answer `result` to a claim freshness request, signed by the
/// fixture's field signer of `signer` (the source itself, or another one)
/// under [`ISOLATED_FIELD_PURPOSE`], with that signer's certificate and the
/// chain above it.
pub fn freshness_result(
    result: &crate::claim_freshness::FreshnessResult,
    signer: crate::field_attestation::FieldSource,
) -> (Vec<u8>, Vec<u8>, Vec<Vec<u8>>) {
    let (certificate, chain) = field_signer_under(signer, ISOLATED_FIELD_PURPOSE);
    let protected = URL_SAFE_NO_PAD
        .encode(json!({ "alg": "ES256", "typ": crate::claim_freshness::RESULT_TYP }).to_string());
    let encoded = URL_SAFE_NO_PAD.encode(result.payload());
    let signature: p256::ecdsa::Signature =
        key(FIELD_SIGNER).sign(&signing_input(&protected, &encoded));
    let jws = json!({
        "payload": encoded,
        "signatures": [{
            "protected": protected,
            "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        }]
    });
    (jws.to_string().into_bytes(), certificate, chain)
}

impl Issued {
    /// The holder's presentation of this passport for one pending request:
    /// its `challenge` and the verifier's `domain`.
    pub fn presentation(&self, challenge: &str, domain: &str) -> Vec<u8> {
        self.presentation_disclosing(challenge, domain, json!({}))
    }

    /// The same presentation disclosing `disclosed_fields`, the root it
    /// states being the passport's: the whole snapshot of revision 1 when it
    /// discloses any field, else an entry by identity alone.
    pub fn presentation_disclosing(
        &self,
        challenge: &str,
        domain: &str,
        disclosed_fields: serde_json::Value,
    ) -> Vec<u8> {
        let disclosure = if disclosed_fields.as_object().is_some_and(|f| !f.is_empty()) {
            json!({ "revision": 1, "complete": true })
        } else {
            serde_json::Value::Null
        };
        self.presentation_deciding(challenge, domain, disclosed_fields, disclosure)
    }

    /// The same presentation disclosing `disclosed_fields` under the
    /// disclosure decision `disclosure` (null for identity alone).
    pub fn presentation_deciding(
        &self,
        challenge: &str,
        domain: &str,
        disclosed_fields: serde_json::Value,
        disclosure: serde_json::Value,
    ) -> Vec<u8> {
        self.presentation_attesting(challenge, domain, (disclosed_fields, json!({})), disclosure)
    }

    /// The same presentation disclosing `disclosed_fields` and carrying the
    /// fields' source evidence `attestations`, under the disclosure decision
    /// `disclosure`.
    pub fn presentation_attesting(
        &self,
        challenge: &str,
        domain: &str,
        maps: (serde_json::Value, serde_json::Value),
        disclosure: serde_json::Value,
    ) -> Vec<u8> {
        self.presentation_answering(challenge, domain, maps, disclosure, &[])
    }

    /// [`Self::presentation_attesting`] with the claims the holder
    /// explicitly `declined`, in request order.
    pub fn presentation_answering(
        &self,
        challenge: &str,
        domain: &str,
        (disclosed_fields, attestations): (serde_json::Value, serde_json::Value),
        disclosure: serde_json::Value,
        declined: &[&str],
    ) -> Vec<u8> {
        let holder = format!("did:sid:{}", self.passport.binding_id);
        let x5c: Vec<String> = std::iter::once(&self.certificate)
            .chain(&self.chain)
            .map(|der| STANDARD.encode(der))
            .collect();
        let payload = json!({
            "type": "SIDBindingPresentation",
            "version": 1,
            "purpose": "authentication",
            "recipient_org": self.recipient.to_string(),
            "created": epoch(SystemTime::now()),
            "challenge": challenge,
            "domain": domain,
            "holder": holder,
            "credential": {
                "subject": holder,
                "disclosure": disclosure,
                "declined": declined,
                "disclosed_fields": disclosed_fields,
                "attestations": attestations,
                "merkle_root": format!("0x{}", hex::encode(self.passport.merkle_root)),
                "proof": { "type": "X509CertificateChain", "x5c": x5c }
            }
        })
        .to_string();
        let protected =
            URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"sid-binding-presentation+jws"}"#);
        let encoded = URL_SAFE_NO_PAD.encode(payload);
        let signature: p256::ecdsa::Signature =
            key(HOLDER).sign(&signing_input(&protected, &encoded));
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
}
