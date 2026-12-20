// SPDX-License-Identifier: AGPL-3.0-only
//! A development platform for tests of whatever receives Binding Passports:
//! a Root, one platform intermediate, an authority per source organization
//! and one holder key, all classical (ECDSA P-256) and derived from fixed
//! seeds. It issues real passports and holder presentations, so a test of a
//! recipient exercises the real verification and not a stand-in.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use p256::ecdsa::signature::Signer;
use serde_json::json;
use sid_plugin::platform_ca::{PlatformCa, PlatformCaSet, PlatformCaState};
use uuid::Uuid;

use crate::binding_passport::{AssuranceLevel, DEVELOPMENT_PASSPORT, Passport};
use crate::presentation::signing_input;
use crate::purpose::DEVELOPMENT_PURPOSES;
use crate::test_certificates::{
    Stated, StatedList, authority, current, key, key_id, name, permits, purposes, signs,
    signs_certificates,
};

const ROOT: u8 = 1;
const INTERMEDIATE: u8 = 2;
const ORGANIZATION: u8 = 3;
const HOLDER: u8 = 4;

const ROOT_NAME: &str = "CN=SID Root";
const INTERMEDIATE_NAME: &str = "CN=SID Platform Intermediate";

/// The serial every organization authority carries.
pub const ORGANIZATION_SERIAL: u32 = 3;

/// The serial every passport carries.
pub const PASSPORT_SERIAL: u32 = 9;

/// The Merkle root every passport states.
const MERKLE_ROOT: [u8; 32] = [7; 32];

fn epoch(at: SystemTime) -> i64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .expect("a time after the epoch")
        .as_secs() as i64
}

fn organization_name(source: Uuid) -> String {
    format!("O={source}")
}

/// The platform intermediate, built once per process: a certificate is named
/// by its exact bytes, so every use of it must be the same certificate.
fn intermediate() -> Vec<u8> {
    static INTERMEDIATE_CERTIFICATE: OnceLock<Vec<u8>> = OnceLock::new();
    INTERMEDIATE_CERTIFICATE
        .get_or_init(|| {
            Stated {
                subject: name(INTERMEDIATE_NAME),
                serial: 2,
                validity: current(),
                extensions: vec![
                    authority(Some(1)),
                    signs_certificates(),
                    purposes(&[DEVELOPMENT_PURPOSES.platform_intermediate]),
                    key_id(&[2; 20]),
                ],
            }
            .signed(&key(INTERMEDIATE), &name(ROOT_NAME), &key(ROOT))
        })
        .clone()
}

/// The authority of organization `source` under the platform intermediate,
/// the same certificate on every call.
pub fn organization_ca(source: Uuid) -> Vec<u8> {
    static AUTHORITIES: OnceLock<Mutex<HashMap<Uuid, Vec<u8>>>> = OnceLock::new();
    AUTHORITIES
        .get_or_init(Mutex::default)
        .lock()
        .expect("the fixture's authorities")
        .entry(source)
        .or_insert_with(|| {
            Stated {
                subject: name(&organization_name(source)),
                serial: ORGANIZATION_SERIAL,
                validity: current(),
                extensions: vec![
                    authority(Some(0)),
                    signs_certificates(),
                    purposes(&[DEVELOPMENT_PURPOSES.organization_ca]),
                    permits(&[&organization_name(source)], true),
                    key_id(&[3; 20]),
                ],
            }
            .signed(
                &key(ORGANIZATION),
                &name(INTERMEDIATE_NAME),
                &key(INTERMEDIATE),
            )
        })
        .clone()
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
    StatedList::new(INTERMEDIATE_NAME, &[2; 20], number, revoked).signed(&key(INTERMEDIATE))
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

/// The participant certificate the platform intermediate issues for site
/// `site` of `organization`, certifying `public_key` (DER
/// `SubjectPublicKeyInfo`) and entered at `mounts`.
pub fn enroll(organization: Uuid, site: Uuid, public_key: &[u8], mounts: &[&str]) -> Vec<u8> {
    use der::Decode;
    use der::oid::AssociatedOid;
    use x509_cert::ext::pkix::{BasicConstraints, SubjectAltName};
    let mounts: Vec<_> = mounts
        .iter()
        .map(|mount| crate::participant::Mount::parse(mount).expect("a mount"))
        .collect();
    Stated {
        subject: crate::participant::participant_subject(organization, site)
            .expect("a participant subject"),
        serial: PARTICIPANT_SERIAL,
        validity: current(),
        extensions: vec![
            crate::test_certificates::extension(
                BasicConstraints::OID,
                true,
                &BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                },
            ),
            signs(),
            purposes(&[DEVELOPMENT_PURPOSES.federation_participant]),
            crate::test_certificates::extension(
                SubjectAltName::OID,
                false,
                &crate::participant::mounts_name(&mounts).expect("the mounts"),
            ),
        ],
    }
    .signed_for(
        x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(public_key).expect("a public key"),
        &name(INTERMEDIATE_NAME),
        &key(INTERMEDIATE),
    )
}

/// List `number` of the authority of organization `source`, revoking the
/// passports whose serials are `revoked`.
pub fn organization_status(source: Uuid, number: u8, revoked: &[u32]) -> Vec<u8> {
    StatedList::new(&organization_name(source), &[3; 20], number, revoked)
        .signed(&key(ORGANIZATION))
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
}

fn issued(passport: Passport, issuer: &str, issuer_key: u8, chain: Vec<Vec<u8>>) -> Issued {
    let mut extensions = vec![signs(), purposes(&[DEVELOPMENT_PASSPORT.key_usage])];
    extensions.extend(
        passport
            .extensions(&DEVELOPMENT_PASSPORT)
            .expect("the passport's extensions"),
    );
    let certificate = Stated {
        subject: passport.subject().expect("the passport's subject"),
        serial: PASSPORT_SERIAL,
        validity: current(),
        extensions,
    }
    .signed(&key(HOLDER), &name(issuer), &key(issuer_key));
    Issued {
        certificate,
        chain,
        passport,
    }
}

fn stated(source_org: Option<Uuid>, binding: Uuid, recipient: Uuid) -> Passport {
    Passport {
        binding_id: binding,
        source_org,
        recipient_org: recipient,
        merkle_root: MERKLE_ROOT,
        instance_id: "instance.sid.example.com".into(),
        assurance_level: AssuranceLevel::Loa2,
    }
}

/// A Personal passport of `binding` for `recipient` certifying the Profile
/// root `root`.
pub fn personal_at(binding: Uuid, recipient: Uuid, root: [u8; 32]) -> Issued {
    let mut passport = stated(None, binding, recipient);
    passport.merkle_root = root;
    issued(passport, INTERMEDIATE_NAME, INTERMEDIATE, Vec::new())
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

/// A Personal passport of `binding` for `recipient`: issued by the platform
/// intermediate itself.
pub fn personal(binding: Uuid, recipient: Uuid) -> Issued {
    issued(
        stated(None, binding, recipient),
        INTERMEDIATE_NAME,
        INTERMEDIATE,
        Vec::new(),
    )
}

/// A Corporate passport of `binding` for `recipient`: issued by the
/// authority of organization `source`.
pub fn corporate(source: Uuid, binding: Uuid, recipient: Uuid) -> Issued {
    issued(
        stated(Some(source), binding, recipient),
        &organization_name(source),
        ORGANIZATION,
        vec![organization_ca(source)],
    )
}

/// A Corporate passport of `binding` for `recipient` certifying the Profile
/// root `root`.
pub fn corporate_at(source: Uuid, binding: Uuid, recipient: Uuid, root: [u8; 32]) -> Issued {
    let mut passport = stated(Some(source), binding, recipient);
    passport.merkle_root = root;
    issued(
        passport,
        &organization_name(source),
        ORGANIZATION,
        vec![organization_ca(source)],
    )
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
/// for an organization.
pub fn field_signer_under(
    source: crate::field_attestation::FieldSource,
    purpose: der::asn1::ObjectIdentifier,
) -> (Vec<u8>, Vec<Vec<u8>>) {
    use der::oid::AssociatedOid;
    use x509_cert::ext::pkix::BasicConstraints;
    let (subject, issuer, issuer_key, chain) = match source {
        crate::field_attestation::FieldSource::Platform => (
            "CN=Platform field attestation".to_owned(),
            INTERMEDIATE_NAME.to_owned(),
            INTERMEDIATE,
            Vec::new(),
        ),
        crate::field_attestation::FieldSource::Organization(organization) => (
            format!("CN=Field attestation,{}", organization_name(organization)),
            organization_name(organization),
            ORGANIZATION,
            vec![organization_ca(organization)],
        ),
    };
    let certificate = Stated {
        subject: name(&subject),
        serial: FIELD_SIGNER_SERIAL,
        validity: current(),
        extensions: vec![
            crate::test_certificates::extension(
                BasicConstraints::OID,
                true,
                &BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                },
            ),
            signs(),
            purposes(&[purpose]),
        ],
    }
    .signed(&key(FIELD_SIGNER), &name(&issuer), &key(issuer_key));
    (certificate, chain)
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
            "recipient_org": self.passport.recipient_org.to_string(),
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
