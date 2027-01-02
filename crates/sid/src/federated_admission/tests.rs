// SPDX-License-Identifier: AGPL-3.0-only
//! Admission over a real store and real passports: the development platform
//! of `sid_fed::test_support` issues them, and the classical recipient
//! verifies them as a self-managed installation does.

use std::sync::Arc;

use jiff::Timestamp;
use sid_core::models::consent::ClaimRequest;
use sid_core::models::{
    ClientCredential, EntryHandle, IssuerAuthority, IssuerHandle, IssuerId, LoginSettings,
    MutationContext, ProfileType,
};
use sid_fed::allocation::ContextAllocation;
use sid_fed::recipient::{ClassicalVerdict, Recipient};
use sid_fed::test_support::{
    Issued, PASSPORT_SERIAL, corporate, hold_platform, organization_ca, organization_status,
    personal,
};
use sid_plugin::entry_connection::EntryConnectionStore;

use super::*;
use crate::test_support::storage;

mod invitation;

const ISSUER: &str = "https://source.sid.example.com/i/0123456789abcdef0123456789abcdef";
const CHALLENGE: &str = "n-0S6_WzA2Mj";

/// Organization `n` of the fixtures: passports and authorities exist only
/// for those.
fn org(n: usize) -> OrgId {
    OrgId::from_uuid(sid_fed::test_support::ORGANIZATIONS[n]).unwrap()
}

/// Binding `n` of the fixtures' passports.
fn binding(n: usize) -> Uuid {
    sid_fed::test_support::BINDINGS[n]
}

fn audit() -> MutationContext {
    AuditEntry::system("test", "federated_admission").into()
}

/// A recipient installation: its store, the recipient that verifies under
/// the platform set it holds, its issuer and one connection.
struct Installed {
    storage: Arc<dyn StorageBackend>,
    recipient: Recipient,
    issuer: OidcIssuer,
    connection: EntryConnection,
}

async fn installed(owner: ConnectionOwner, source: Option<OrgId>) -> Installed {
    let storage = storage().await;
    // Field signers are accepted under the isolated test purpose only.
    let recipient = Recipient::new(storage.clone(), ClassicalVerdict)
        .with_isolated_field_purpose(sid_fed::test_support::ISOLATED_FIELD_PURPOSE);
    hold_platform(&recipient, 1, &[]).await;
    let handle = IssuerHandle::generate();
    let issuer = OidcIssuer {
        id: IssuerId::generate(),
        canonical_url: format!("https://sid.example.com/i/{handle}"),
        handle,
        authority: IssuerAuthority::Local,
        recipient_org: org(1),
        created_at: Timestamp::now(),
    };
    let handle = EntryHandle::generate();
    let connection = EntryConnection {
        handle,
        owner,
        name: "Source".into(),
        issuer: ISSUER.into(),
        source,
        recipient_issuer: issuer.id,
        callback: format!("{}/auth/federation/{handle}/callback", issuer.canonical_url),
        use_return: None,
        client_id: "recipient-client".into(),
        // Admission reads what the token proves, not the registration's
        // purpose: these entries hold for either.
        client_registration: sid_core::models::ClientRegistration::FederationSite,
        credential: ClientCredential::SecretBasic(sid_keys::EncryptedField {
            ciphertext: vec![5; 48],
            nonce: [5; 12],
            key_version: 1,
            context: "test".into(),
        }),
        enabled: true,
        revision: 0,
        created_at: Timestamp::from_microsecond(Timestamp::now().as_microsecond()).unwrap(),
        updated_at: Timestamp::from_microsecond(Timestamp::now().as_microsecond()).unwrap(),
    };
    // Admission reads the connection back as the entry used it.
    storage
        .create_entry_connection(&connection, audit())
        .await
        .unwrap();
    Installed {
        storage,
        recipient,
        issuer,
        connection,
    }
}

impl Installed {
    fn organization(&self) -> Uuid {
        self.issuer.recipient_org.into()
    }

    /// Hold the status the authority of `source` publishes, revoking the
    /// passports whose serials are `revoked`.
    async fn status(&self, source: OrgId, number: u8, revoked: &[u32]) {
        let source: Uuid = source.into();
        self.recipient
            .record_issuer_status(
                ContextAllocation::Development,
                source,
                &organization_ca(source),
                &[],
                &organization_status(source, number, revoked),
                SystemTime::now(),
            )
            .await
            .unwrap();
    }

    /// Set the recipient's two admissions and the organizations whose
    /// Corporate Profiles it admits.
    async fn settings(&self, personal: bool, foreign_corporate: bool, sources: &[OrgId]) {
        let held = self.storage.login_settings().await.unwrap();
        let next = LoginSettings {
            allow_personal_profiles: personal,
            allow_foreign_corporate_profiles: foreign_corporate,
            admitted_sources: sources.to_vec().try_into().unwrap(),
            status_policy: held
                .as_ref()
                .map(|held| held.status_policy)
                .unwrap_or_default(),
            revision: held.as_ref().map_or(1, |held| held.revision + 1),
            source_names: Default::default(),
            pending_comparison: None,
        };
        assert!(
            self.storage
                .set_login_settings(&next, held.as_ref(), audit())
                .await
                .unwrap()
        );
    }

    /// Keep the held settings as they are and make them wait for comparison
    /// with the platform's record, for `reason`.
    async fn waiting(&self, reason: sid_core::models::ComparisonReason) {
        let held = self.storage.login_settings().await.unwrap().unwrap();
        let next = LoginSettings {
            pending_comparison: Some(sid_core::models::PendingComparison {
                reason,
                platform: None,
            }),
            ..held.clone()
        };
        assert!(
            self.storage
                .set_login_settings(&next, Some(&held), audit())
                .await
                .unwrap()
        );
    }

    async fn admit(&self, subject: Uuid, presentation: Option<&[u8]>) -> Result<Record, Refused> {
        admit(
            self.storage.as_ref(),
            &self.recipient,
            self.issuer.recipient_org,
            &self.connection,
            subject,
            Pending {
                presentation,
                issuer_site: None,
                challenge: CHALLENGE,
                verifier_context: &self.connection.callback,
                claims: &[],
                condition: None,
                use_scope: None,
                registration_enabled: true,
                invitation: None,
            },
            SystemTime::now(),
        )
        .await
        .map(|admitted| admitted.record)
    }

    /// The fence [`admit`] holds the session commit to.
    async fn fence_of(&self, subject: Uuid, presentation: &[u8]) -> Option<ActorFence> {
        admit(
            self.storage.as_ref(),
            &self.recipient,
            self.issuer.recipient_org,
            &self.connection,
            subject,
            Pending {
                presentation: Some(presentation),
                issuer_site: None,
                challenge: CHALLENGE,
                verifier_context: &self.connection.callback,
                claims: &[],
                condition: None,
                use_scope: None,
                registration_enabled: true,
                invitation: None,
            },
            SystemTime::now(),
        )
        .await
        .unwrap()
        .fence
    }

    fn present(&self, issued: &Issued) -> Vec<u8> {
        issued.presentation(CHALLENGE, &self.connection.callback)
    }

    async fn recorded(&self, subject: Uuid) -> Option<sid_core::models::ProfileId> {
        self.storage
            .get_principal_by_value(
                PrincipalType::FederatedSubject,
                &federated_subject_value(ISSUER, &subject.to_string()),
            )
            .await
            .unwrap()
            .and_then(|principal| principal.assigned_profile_id)
    }
}

// A passport no organization issued is a Personal Profile's; one another
// organization issued is that organization's Corporate Profile's; one the
// recipient's own organization issued is not an outside identity at all.
// Bug prevented: every other organization collapsed into one kind, so
// naming one admitted all, or an own Corporate Profile entering as a
// visitor past its assignment, or a passport naming something that is no
// organization getting an origin.
#[test]
fn the_origin_is_the_organization_the_passport_names() {
    let (own, other) = (org(1), org(0));
    let passport = |source: Option<Uuid>| {
        personal(binding(1), own.into())
            .passport
            .clone()
            .with_source(source)
    };
    assert_eq!(
        origin(&passport(None), own).unwrap(),
        Some(Origin::Personal)
    );
    assert_eq!(
        origin(&passport(Some(other.into())), own).unwrap(),
        Some(Origin::Corporate(other))
    );
    assert_eq!(origin(&passport(Some(own.into())), own).unwrap(), None);
    let no_organization = origin(&passport(Some(Uuid::nil())), own);
    assert!(
        matches!(no_organization, Err(Refused::NotAdmitted)),
        "{no_organization:?}"
    );
}

/// Whether the acceptance's request check passes what a presentation
/// disclosed, decided and declined for `claims`.
fn answers_request(
    claims: &[ClaimRequest],
    disclosed: &[sid_fed::disclosure::DisclosedField],
    disclosure: Option<&sid_fed::presentation::DisclosureDecision>,
    declined: &[String],
) -> bool {
    sid_fed::presentation::answers_request(claims, (disclosed, &[]), disclosure, declined).is_ok()
}

/// The required claim of `claims` the acceptance's request check finds
/// `disclosed` does not answer, under a decision.
fn unanswered<'c>(
    claims: &'c [ClaimRequest],
    disclosed: &[sid_fed::disclosure::DisclosedField],
) -> Option<&'c str> {
    let decision = sid_fed::presentation::DisclosureDecision {
        revision: 1,
        complete: true,
        reuse: None,
    };
    match sid_fed::presentation::answers_request(claims, (disclosed, &[]), Some(&decision), &[]) {
        Err(sid_fed::presentation::PresentationError::RequiredNotDisclosed(name)) => claims
            .iter()
            .find(|claim| claim.claim_name == name)
            .map(|claim| claim.claim_name.as_str()),
        _ => None,
    }
}

// A required value claim is answered only by the proven field of exactly
// its name: a given name does not answer the formatted `name`, an optional
// claim left out answers nothing it needs to, and no proven field answers a
// required attestation. Bug prevented: an entry admitted on the OIDC `name`
// projection with no committed field behind it, or a required claim taken
// as met because another field of the same scope was disclosed.
#[test]
fn a_required_claim_is_answered_only_by_its_own_proven_field() {
    use sid_core::models::consent::{ClaimRequest, ClaimType};
    use sid_fed::disclosure::DisclosedField;
    let given = vec![DisclosedField {
        schema_version: "v1".into(),
        name: "given_name".into(),
        value: "Dmitry".into(),
    }];
    let required = |name: &str, claim_type| ClaimRequest::required(name, claim_type);
    assert_eq!(
        unanswered(&[required("given_name", ClaimType::Data)], &given),
        None
    );
    assert_eq!(
        unanswered(&[required("name", ClaimType::Data)], &given),
        Some("name")
    );
    assert_eq!(
        unanswered(
            &[
                required("given_name", ClaimType::Data),
                ClaimRequest::optional("phone_number", ClaimType::Data),
            ],
            &given
        ),
        None
    );
    assert_eq!(
        unanswered(&[required("phone_number", ClaimType::Data)], &given),
        Some("phone_number")
    );
    assert_eq!(
        unanswered(&[required("given_name", ClaimType::Attestation)], &given),
        Some("given_name")
    );
    // A bare value is self-declared: it answers no claim that requires the
    // source's verification of it.
    assert_eq!(
        unanswered(
            &[required("given_name", ClaimType::Data).verified()],
            &given
        ),
        Some("given_name")
    );
    assert_eq!(unanswered(&[], &[]), None);
}

// What a presentation discloses answers exactly what the entry asked: an
// entry that asked for nothing accepts only identity alone (a signed
// complete replacement with empty maps is refused, as it would clear what
// the recipient holds), and a value is accepted only where the entry asked
// for that value by its name, not where it asked only for its verification.
// Bug prevented: an identity-only entry clearing the recipient's snapshot,
// or a value received that the entry never asked for.
#[test]
fn a_presentation_answers_only_what_the_entry_asked() {
    use sid_core::models::consent::{ClaimRequest, ClaimType};
    use sid_fed::disclosure::DisclosedField;
    use sid_fed::presentation::DisclosureDecision;
    let given = vec![DisclosedField {
        schema_version: "v1".into(),
        name: "given_name".into(),
        value: "Dmitry".into(),
    }];
    let whole = DisclosureDecision {
        revision: 3,
        complete: true,
        reuse: None,
    };
    assert!(answers_request(&[], &[], None, &[]));
    assert!(!answers_request(&[], &[], Some(&whole), &[]));
    assert!(!answers_request(&[], &given, Some(&whole), &[]));
    let value = [ClaimRequest::optional("given_name", ClaimType::Data)];
    assert!(answers_request(&value, &given, Some(&whole), &[]));
    // A confirmed replacement with nothing shared, for an entry that asked.
    assert!(answers_request(&value, &[], Some(&whole), &[]));
    let verification = [ClaimRequest::optional("given_name", ClaimType::Attestation)];
    assert!(!answers_request(&verification, &given, Some(&whole), &[]));
    // Nor is a bare value an answer where the entry asked for the value
    // only with its verification.
    let verified = [ClaimRequest::optional("given_name", ClaimType::Data).verified()];
    assert!(!answers_request(&verified, &given, Some(&whole), &[]));
    assert!(answers_request(&verified, &[], Some(&whole), &[]));
    let other = [ClaimRequest::optional("phone_number", ClaimType::Data)];
    assert!(!answers_request(&other, &given, Some(&whole), &[]));
}

// The claims a holder declined answer the entry only where it asked for
// them and a refusal is the holder's to make (an optional claim, or a
// demanded one, which the holder may deny), each in the signed request's
// order, the order of the names, whatever order the entry kept its claims
// in: an unrequested or a required claim declined, or two refusals out of
// that order, are refused, and an entry that asked for nothing takes no
// refusal. Bug prevented: a refusal of a required claim passing as an
// answer, a refusal recorded for a claim the recipient never asked about,
// a demanded claim's refusal turning the entry away, or a valid pair of
// refusals refused because the entry kept another order than the signer.
#[test]
fn a_presentation_declines_only_claims_the_entry_left_to_the_holder() {
    use sid_core::models::consent::{ClaimRequest, ClaimType};
    use sid_fed::presentation::DisclosureDecision;
    let whole = DisclosureDecision {
        revision: 2,
        complete: true,
        reuse: None,
    };
    let names = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
    // Kept in another order than the signed one, which is by name.
    let asked = [
        ClaimRequest::required("given_name", ClaimType::Data),
        ClaimRequest::optional("phone_number", ClaimType::Data),
        ClaimRequest::demanded("family_name", ClaimType::Data, "addressing letters"),
    ];
    // The required given name is disclosed.
    let given = [sid_fed::disclosure::DisclosedField {
        schema_version: "v1".into(),
        name: "given_name".into(),
        value: "Dmitry".into(),
    }];
    assert!(answers_request(
        &asked,
        &given,
        Some(&whole),
        &names(&["family_name"])
    ));
    assert!(answers_request(
        &asked,
        &given,
        Some(&whole),
        &names(&["family_name", "phone_number"])
    ));
    for declined in [
        names(&["phone_number", "family_name"]),
        names(&["given_name"]),
        names(&["email"]),
    ] {
        assert!(
            !answers_request(&asked, &given, Some(&whole), &declined),
            "{declined:?}"
        );
    }
    assert!(!answers_request(&[], &[], None, &names(&["family_name"])));
}

/// A Profile tree of schema `v1` holding `given_name` at leaf 0 and
/// `phone_number` at leaf 1, the rest padding.
fn profile_tree(given_name: &str, phone: &str) -> (sid_fed::test_support::Tree, [[u8; 32]; 16]) {
    use sid_crypto::profile_tree::field_leaf;
    let mut leaves = [[0u8; 32]; 16];
    leaves[0] = field_leaf("v1", "given_name", &[0xa0; 32], given_name.as_bytes());
    leaves[1] = field_leaf("v1", "phone_number", &[0xb1; 32], phone.as_bytes());
    for (index, leaf) in leaves.iter_mut().enumerate().skip(2) {
        *leaf = [u8::try_from(index).unwrap() * 0x11; 32];
    }
    (sid_fed::test_support::Tree::new(&leaves), leaves)
}

impl Installed {
    /// Admit `subject`, whose Personal passport certifies `tree`, on an entry
    /// asking for its given name and phone, with a presentation disclosing
    /// `fields` (`given_name`, `phone_number`) under `decision`.
    async fn admit_disclosing(
        &self,
        subject: Uuid,
        tree: &(sid_fed::test_support::Tree, [[u8; 32]; 16]),
        values: (&str, &str),
        fields: &[&str],
        decision: serde_json::Value,
    ) -> Result<Admitted, Refused> {
        use sid_core::models::consent::{ClaimRequest, ClaimType};
        use sid_fed::test_support::{disclosed, personal_at};
        let (tree, leaves) = tree;
        let mut disclosed_fields = serde_json::Map::new();
        if fields.contains(&"given_name") {
            disclosed_fields.insert(
                "given_name".into(),
                disclosed(tree, "v1", values.0, &[0xa0; 32], 0, &leaves[0]),
            );
        }
        if fields.contains(&"phone_number") {
            disclosed_fields.insert(
                "phone_number".into(),
                disclosed(tree, "v1", values.1, &[0xb1; 32], 1, &leaves[1]),
            );
        }
        let jws = personal_at(subject, self.organization(), tree.root()).presentation_deciding(
            CHALLENGE,
            &self.connection.callback,
            serde_json::Value::Object(disclosed_fields),
            decision,
        );
        let claims = [
            ClaimRequest::optional("given_name", ClaimType::Data),
            ClaimRequest::optional("phone_number", ClaimType::Data),
        ];
        admit(
            self.storage.as_ref(),
            &self.recipient,
            self.issuer.recipient_org,
            &self.connection,
            subject,
            Pending {
                presentation: Some(&jws),
                issuer_site: None,
                challenge: CHALLENGE,
                verifier_context: &self.connection.callback,
                claims: &claims,
                condition: None,
                use_scope: None,
                registration_enabled: true,
                invitation: None,
            },
            SystemTime::now(),
        )
        .await
    }
}

// The source's confirmation of an email is kept with what it confirms: an
// entry asking for the confirmation alone keeps the email confirmed with no
// address, which answers an application's request for the verification and
// none for the value; a later entry of the same revision asking for the
// verified address joins it, which then answers a value request requiring
// its verification. Bug prevented: a verified address kept as a bare one,
// or a confirmation alone read as an empty address.
#[tokio::test]
async fn a_sources_confirmation_is_kept_with_what_it_confirms() {
    use sid_core::models::consent::{ClaimRequest, ClaimType, claim_values, disclosed_for};
    use sid_fed::field_attestation::{FieldAttestation, FieldSource};
    use sid_fed::test_support::{attested, disclosed, personal_at};
    let i = installed(ConnectionOwner::Administration, None).await;
    i.settings(true, false, &[]).await;
    let subject = binding(1);
    let address = "alice@sid.example.com";
    let salt = [0xc2; 32];
    let mut leaves = [[0u8; 32]; 16];
    leaves[1] = sid_crypto::profile_tree::field_leaf("v1", "email", &salt, address.as_bytes());
    for (index, leaf) in leaves.iter_mut().enumerate() {
        if index != 1 {
            *leaf = [u8::try_from(index).unwrap() * 0x11; 32];
        }
    }
    let tree = sid_fed::test_support::Tree::new(&leaves);
    let statement = FieldAttestation {
        source: FieldSource::Platform,
        name: "email".into(),
        schema_version: "v1".into(),
        commitment: leaves[1],
        method: "email_code".into(),
        assurance_level: "basic".into(),
        verified_at: Timestamp::now().as_second() - 3600,
        valid_until: None,
    };
    let entry = |maps: (serde_json::Value, serde_json::Value),
                 decision: serde_json::Value,
                 claims: Vec<ClaimRequest>| {
        let jws = personal_at(subject, i.organization(), tree.root()).presentation_attesting(
            CHALLENGE,
            &i.connection.callback,
            maps,
            decision,
        );
        let i = &i;
        async move {
            let admitted = admit(
                i.storage.as_ref(),
                &i.recipient,
                i.issuer.recipient_org,
                &i.connection,
                subject,
                Pending {
                    presentation: Some(&jws),
                    issuer_site: None,
                    challenge: CHALLENGE,
                    verifier_context: &i.connection.callback,
                    claims: &claims,
                    condition: None,
                    use_scope: None,
                    registration_enabled: true,
                    invitation: None,
                },
                SystemTime::now(),
            )
            .await
            .unwrap();
            let reference = admitted.record.profile.id;
            keep_disclosure(
                i.storage.as_ref(),
                reference,
                &admitted.presented().unwrap(),
            )
            .await
            .unwrap();
            let profile = i.storage.get_profile(reference).await.unwrap().unwrap();
            let kept = i.storage.admitted_disclosure(reference).await.unwrap();
            claim_values(&profile, None, None, kept.as_ref(), Timestamp::now())
        }
    };
    let value = ClaimRequest::optional("email", ClaimType::Data);
    let verification = ClaimRequest::optional("email", ClaimType::Attestation);
    let verified_value = ClaimRequest::optional("email", ClaimType::Data).verified();

    let alone = entry(
        (
            serde_json::json!({}),
            serde_json::json!({ "email": attested(&statement, Some((&tree, 1))) }),
        ),
        serde_json::json!({ "revision": 1, "complete": false }),
        vec![verification.clone()],
    )
    .await;
    assert_eq!(disclosed_for(&value, &alone), None, "no address");
    assert_eq!(
        disclosed_for(&verification, &alone).map(|v| (v.value, v.verified)),
        Some((String::new(), Some(true)))
    );

    let verified = entry(
        (
            serde_json::json!({ "email": disclosed(&tree, "v1", address, &salt, 1, &leaves[1]) }),
            serde_json::json!({ "email": attested(&statement, None) }),
        ),
        serde_json::json!({ "revision": 1, "complete": false }),
        vec![verified_value.clone()],
    )
    .await;
    for request in [&value, &verified_value] {
        assert_eq!(
            disclosed_for(request, &verified).map(|v| (v.value, v.verified)),
            Some((address.to_owned(), Some(true)))
        );
    }
}

// An installation that takes only addresses of its domain registers an
// outside identity by the address its source disclosed and verified: no
// address, one nobody verified, and the confirmation that some address is
// verified are refused with nothing created, and with the registration
// switch off so is the verified one. Bug prevented: a stated address, or a
// confirmation naming no address, opening a domain-restricted installation,
// or a first entry creating an account where registration is off.
#[tokio::test]
async fn a_first_entry_shows_its_domain_by_a_verified_address_only() {
    use sid_core::enrollment::EnrollmentDenialReason;
    use sid_core::models::consent::ClaimType;
    use sid_core::models::{EnrollmentMode, SecurityPolicy};
    use sid_crypto::profile_tree::field_leaf;
    use sid_fed::field_attestation::{FieldAttestation, FieldSource};
    use sid_fed::test_support::{attested, disclosed, personal_at};

    let subject = binding(0);
    let (salt, address) = ([0x5a; 32], "alice@sid.example.com");
    let mut leaves: [[u8; 32]; 16] =
        std::array::from_fn(|index| [u8::try_from(index).unwrap() * 0x11; 32]);
    leaves[1] = field_leaf("v1", "email", &salt, address.as_bytes());
    let tree = sid_fed::test_support::Tree::new(&leaves);
    let statement = FieldAttestation {
        source: FieldSource::Platform,
        name: "email".into(),
        schema_version: "v1".into(),
        commitment: leaves[1],
        method: "email_code".into(),
        assurance_level: "basic".into(),
        verified_at: Timestamp::now().as_second() - 3600,
        valid_until: None,
    };

    let i = installed(ConnectionOwner::Administration, None).await;
    i.settings(true, false, &[]).await;
    let mut policy = SecurityPolicy::ce_default().enrollment;
    policy.mode = EnrollmentMode::DomainRestricted;
    policy.allowed_domains = vec!["sid.example.com".into()];
    i.storage
        .set_enrollment_policy(&policy, audit())
        .await
        .unwrap();

    let value = || disclosed(&tree, "v1", address, &salt, 1, &leaves[1]);
    let none = || serde_json::json!({});
    let plain = ClaimRequest::optional("email", ClaimType::Data);
    let confirmation = ClaimRequest::optional("email", ClaimType::Attestation);
    let with_its_verification = plain.clone().verified();
    let enter = |claim: &ClaimRequest, fields, attestations, registration_enabled| {
        let claims = [claim.clone()];
        let jws = personal_at(subject, i.organization(), tree.root()).presentation_attesting(
            CHALLENGE,
            &i.connection.callback,
            (fields, attestations),
            serde_json::json!({ "revision": 1, "complete": false }),
        );
        let i = &i;
        async move {
            admit(
                i.storage.as_ref(),
                &i.recipient,
                i.issuer.recipient_org,
                &i.connection,
                subject,
                Pending {
                    presentation: Some(&jws),
                    issuer_site: None,
                    challenge: CHALLENGE,
                    verifier_context: &i.connection.callback,
                    claims: &claims,
                    condition: None,
                    use_scope: None,
                    registration_enabled,
                    invitation: None,
                },
                SystemTime::now(),
            )
            .await
        }
    };

    for (shown, claim, fields, attestations) in [
        ("no address", &plain, none(), none()),
        (
            "an unverified address",
            &plain,
            serde_json::json!({ "email": value() }),
            none(),
        ),
        (
            "a confirmation without its address",
            &confirmation,
            none(),
            serde_json::json!({ "email": attested(&statement, Some((&tree, 1))) }),
        ),
    ] {
        let refused = enter(claim, fields, attestations, true).await;
        assert!(
            matches!(
                refused,
                Err(Refused::NotEnrolled(RecordError::NotEnrolled(
                    EnrollmentDenialReason::EmailRequired
                )))
            ),
            "{shown}: {:?}",
            refused.err()
        );
    }
    let verified = || {
        (
            serde_json::json!({ "email": value() }),
            serde_json::json!({ "email": attested(&statement, None) }),
        )
    };
    let (fields, attestations) = verified();
    let closed = enter(&with_its_verification, fields, attestations, false).await;
    assert!(
        matches!(
            closed,
            Err(Refused::NotEnrolled(RecordError::RegistrationClosed))
        ),
        "{:?}",
        closed.err()
    );
    assert_eq!(i.recorded(subject).await, None, "nothing was created");

    let (fields, attestations) = verified();
    let admitted = enter(&with_its_verification, fields, attestations, true)
        .await
        .unwrap();
    assert!(admitted.record.created);
    // Registered, it returns whatever it shows and with registration off.
    let back = enter(&plain, none(), none(), false).await.unwrap();
    assert_eq!(back.record.profile.id, admitted.record.profile.id);
}

// The organization's own application reads, of whoever another authority
// holds, what the signed answer of the entry for it brought, in the form it
// asked: a Personal Profile, and A's Corporate Profile through the platform
// and through A itself. Another application of the installation reads none of
// it. Bug prevented: an answer verified at the entry that the application
// still asks consent for or never sees, a confirmation turning into the
// address, or one application's answer released to the next.
#[tokio::test]
async fn an_own_application_reads_the_signed_answer_of_its_entry() {
    use sid_core::models::consent::{ClaimType, claim_values};
    use sid_core::models::own_use::OwnUse;
    use sid_crypto::profile_tree::field_leaf;
    use sid_fed::field_attestation::{FieldAttestation, FieldSource};
    use sid_fed::test_support::{attested, corporate_at, disclosed, personal_at};

    let a = org(0);
    let subject = binding(0);
    let (salt, name) = ([0x5a; 32], "Alice");
    // The snapshot the fixtures' passports of this Binding certify.
    let mut leaves: [[u8; 32]; 16] =
        std::array::from_fn(|index| [u8::try_from(index).unwrap() * 0x11; 32]);
    leaves[1] = field_leaf("v1", "email", &salt, b"alice@sid.example.com");
    leaves[2] = field_leaf("v1", "given_name", &salt, name.as_bytes());
    let tree = sid_fed::test_support::Tree::new(&leaves);

    let application = use_scope("own-application", Some("resource"));
    let requests = [
        ClaimRequest::optional("given_name", ClaimType::Data),
        ClaimRequest::optional("email", ClaimType::Attestation),
    ];
    let scopes = ["openid", "profile", "email"].map(str::to_owned);
    for source in [FieldSource::Platform, FieldSource::Organization(a.into())] {
        let i = installed(ConnectionOwner::Administration, None).await;
        i.settings(true, true, &[a]).await;
        i.status(a, 1, &[]).await;
        let mut routes = vec![i.connection.clone()];
        let issued = match source {
            FieldSource::Platform => personal_at(subject, i.organization(), tree.root()),
            FieldSource::Organization(org) => {
                let handle = EntryHandle::generate();
                let direct = EntryConnection {
                    handle,
                    issuer: "https://a.sid.example.com/i/0123456789abcdef0123456789abcdef".into(),
                    source: Some(a),
                    callback: format!(
                        "{}/auth/federation/{handle}/callback",
                        i.issuer.canonical_url
                    ),
                    ..i.connection.clone()
                };
                i.storage
                    .create_entry_connection(&direct, audit())
                    .await
                    .unwrap();
                routes.push(direct);
                corporate_at(org, subject, i.organization(), tree.root())
            }
        };
        let confirmed = FieldAttestation {
            source,
            name: "email".into(),
            schema_version: "v1".into(),
            commitment: leaves[1],
            method: "email_code".into(),
            assurance_level: "basic".into(),
            verified_at: Timestamp::now().as_second() - 3600,
            valid_until: None,
        };
        for connection in &routes {
            let jws = issued.presentation_attesting(
                CHALLENGE,
                &connection.callback,
                (
                    serde_json::json!({
                        "given_name": disclosed(&tree, "v1", name, &salt, 2, &leaves[2]),
                    }),
                    serde_json::json!({ "email": attested(&confirmed, Some((&tree, 1))) }),
                ),
                serde_json::json!({ "revision": 1, "complete": false }),
            );
            let admitted = admit(
                i.storage.as_ref(),
                &i.recipient,
                i.issuer.recipient_org,
                connection,
                subject,
                Pending {
                    presentation: Some(&jws),
                    issuer_site: None,
                    challenge: CHALLENGE,
                    verifier_context: &connection.callback,
                    claims: &requests,
                    condition: None,
                    use_scope: Some(application),
                    registration_enabled: true,
                    invitation: None,
                },
                SystemTime::now(),
            )
            .await
            .unwrap();
            let reference = admitted.record.profile.id;
            keep_disclosure(
                i.storage.as_ref(),
                reference,
                &admitted.presented().unwrap(),
            )
            .await
            .unwrap();

            let profile = i.storage.get_profile(reference).await.unwrap().unwrap();
            let kept = i.storage.admitted_disclosure(reference).await.unwrap();
            let values = claim_values(&profile, None, None, kept.as_ref(), Timestamp::now());
            let released = |scope| {
                let own = OwnUse::of(&requests, &scopes, &values, scope).unwrap();
                own.released(&values, scope)
                    .into_iter()
                    .map(|claim| {
                        let answer = claim.disclosed;
                        (claim.claim_name, answer.value, answer.verified)
                    })
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                released(application),
                [
                    ("given_name".to_owned(), name.to_owned(), None),
                    ("email".to_owned(), String::new(), Some(true)),
                ],
                "{source:?} through {}",
                connection.issuer
            );
            assert_eq!(released(use_scope("another", Some("resource"))), []);
        }
    }
}

// What an admitted outside identity discloses is kept with its local
// reference only once its sign-in committed, then follows the holder's
// decisions: admitting alone keeps nothing; a whole set of revision 1 is
// kept as proven; identity alone leaves it; a part of a newer revision
// replaces it with only what it proves; a presentation contradicting the
// kept revision (another value at another root under the same revision) is
// refused before any session. Bug prevented: values kept for a sign-in that
// never committed, an identity-only entry erasing them, or a contradicting
// answer overwriting what was proven.
#[tokio::test]
async fn an_admitted_disclosure_is_kept_once_its_sign_in_commits() {
    let i = installed(ConnectionOwner::Administration, None).await;
    i.settings(true, false, &[]).await;
    let subject = binding(1);
    let first_tree = profile_tree("Dmitry", "+380501234567");
    let whole = serde_json::json!({ "revision": 1, "complete": true });

    let admitted = i
        .admit_disclosing(
            subject,
            &first_tree,
            ("Dmitry", "+380501234567"),
            &["given_name", "phone_number"],
            whole.clone(),
        )
        .await
        .unwrap();
    let reference = admitted.record.profile.id;
    // Admitted, but its sign-in has not committed: nothing is kept.
    assert_eq!(
        i.storage.admitted_disclosure(reference).await.unwrap(),
        None
    );
    let presented = admitted.presented().expect("a decision with values");
    keep_disclosure(i.storage.as_ref(), reference, &presented)
        .await
        .unwrap();
    let kept = i
        .storage
        .admitted_disclosure(reference)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((kept.revision, kept.complete), (1, true));
    assert_eq!(kept.root, first_tree.0.root());
    let names: Vec<_> = kept
        .values
        .iter()
        .map(|v| (&*v.name, v.value.as_deref()))
        .collect();
    assert_eq!(
        names,
        [
            ("given_name", Some("Dmitry")),
            ("phone_number", Some("+380501234567"))
        ]
    );
    // The completion repeated (a lost response) keeps nothing new.
    keep_disclosure(i.storage.as_ref(), reference, &presented)
        .await
        .unwrap();
    assert_eq!(
        i.storage.admitted_disclosure(reference).await.unwrap(),
        Some(kept.clone())
    );

    // Identity alone: nothing to keep, nothing changed.
    let alone = i
        .admit_disclosing(
            subject,
            &first_tree,
            ("Dmitry", "+380501234567"),
            &[],
            serde_json::Value::Null,
        )
        .await;
    // The entry asked for optional values only: identity alone is admitted
    // and decides nothing to keep.
    assert!(alone.unwrap().presented().is_none());
    assert_eq!(
        i.storage.admitted_disclosure(reference).await.unwrap(),
        Some(kept.clone())
    );

    // Revision 1 again, at another root with another name: refused before
    // any session, nothing changed.
    let edited = profile_tree("Vasily", "+380501234567");
    let contradiction = i
        .admit_disclosing(
            subject,
            &edited,
            ("Vasily", "+380501234567"),
            &["given_name"],
            whole,
        )
        .await;
    assert!(
        matches!(
            contradiction,
            Err(Refused::Disclosure(
                sid_core::models::admitted_disclosure::MergeError::Contradicts
            ))
        ),
        "{contradiction:?}"
    );

    // Revision 2, a part with the new name: kept alone, the phone of
    // revision 1 is not carried over.
    let newer = i
        .admit_disclosing(
            subject,
            &edited,
            ("Vasily", "+380501234567"),
            &["given_name"],
            serde_json::json!({ "revision": 2, "complete": false }),
        )
        .await
        .unwrap();
    keep_disclosure(i.storage.as_ref(), reference, &newer.presented().unwrap())
        .await
        .unwrap();
    let kept = i
        .storage
        .admitted_disclosure(reference)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((kept.revision, kept.complete), (2, false));
    let names: Vec<_> = kept
        .values
        .iter()
        .map(|v| (&*v.name, v.value.as_deref()))
        .collect();
    assert_eq!(names, [("given_name", Some("Vasily"))]);
}

// A held answer offered by the entry and referred to by the holder is told
// apart at B from a wrong reference: with the copy kept, the reference
// completes from it; with the copy replaced by a newer revision for that
// use, or lost, B refuses nothing to the holder and asks for a fresh entry
// (held answer lost); a reference to another answer than the offered one
// is refused outright, kept copy or not. Bug prevented: a lost copy read
// as an answer never asked for (a final refusal and a second login), or a
// substituted reference starting the entry again.
#[tokio::test]
async fn a_lost_held_answer_is_recovered_and_a_wrong_reference_refused() {
    use base64::Engine as _;
    use sid_core::models::consent::{ClaimLevel as CoreLevel, ClaimType};
    use sid_fed::disclosure_request::{
        ClaimKind, ClaimLevel, ClaimSubscription, DisclosureRequest, RequestedClaim,
    };
    use sid_fed::held_disclosure::ConditionContext;
    use sid_fed::test_support::{disclosed, personal_at};
    const REPEAT: &str = "n-repeat-0S6_Wz";
    let i = installed(ConnectionOwner::Administration, None).await;
    i.settings(true, false, &[]).await;
    let subject = binding(1);
    let scope = use_scope("app", None);
    let claims = [ClaimRequest::optional("given_name", ClaimType::Data)];
    assert_eq!(claims[0].level, CoreLevel::Optional);
    let pending = |presentation: &'_ [u8], challenge: &'static str, condition: Option<&'_ [u8]>| {
        (
            presentation.to_vec(),
            challenge,
            condition.map(<[u8]>::to_vec),
        )
    };
    let run = |(jws, challenge, condition): (Vec<u8>, &'static str, Option<Vec<u8>>)| {
        let i = &i;
        let claims = &claims;
        async move {
            admit(
                i.storage.as_ref(),
                &i.recipient,
                i.issuer.recipient_org,
                &i.connection,
                subject,
                Pending {
                    presentation: Some(&jws),
                    issuer_site: None,
                    challenge,
                    verifier_context: &i.connection.callback,
                    claims,
                    condition: condition.as_deref(),
                    use_scope: Some(scope),
                    registration_enabled: true,
                    invitation: None,
                },
                SystemTime::now(),
            )
            .await
        }
    };
    // The first entry delivers the given name whole for this use; kept.
    let (tree, leaves) = profile_tree("Dmitry", "+380501234567");
    let first = personal_at(subject, i.organization(), tree.root()).presentation_deciding(
        CHALLENGE,
        &i.connection.callback,
        serde_json::json!({
            "given_name": disclosed(&tree, "v1", "Dmitry", &[0xa0; 32], 0, &leaves[0]),
        }),
        serde_json::json!({ "revision": 1, "complete": true }),
    );
    let admitted = run(pending(&first, CHALLENGE, None)).await.unwrap();
    let reference = admitted.record.profile.id;
    keep_disclosure(
        i.storage.as_ref(),
        reference,
        &admitted.presented().unwrap(),
    )
    .await
    .unwrap();

    // The repeat entry offers that held answer in its signed request.
    let kept = i
        .storage
        .admitted_disclosure(reference)
        .await
        .unwrap()
        .unwrap();
    let held = held_answer(&kept, subject, scope).expect("held for this use");

    // A new entry offers it only for a session here that is already this
    // identity, for this use and towards its source.
    let session = sid_core::models::Session::new(
        reference,
        None,
        Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    let offered = held_offer(
        i.storage.as_ref(),
        &i.recipient,
        &i.connection,
        Some(&session),
        Some(scope),
    )
    .await
    .unwrap()
    .expect("offered for this identity and use");
    assert_eq!(offered, held);
    let stranger = sid_core::models::Session::new(
        sid_core::models::ProfileId::generate(),
        None,
        Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    // An organization's installation: not the source of a Personal answer.
    let of_an_organization = EntryConnection {
        source: Some(org(0)),
        ..i.connection.clone()
    };
    for (connection, use_scope, offered_for) in [
        (&of_an_organization, Some(scope), Some(&session)),
        // Another use.
        (&i.connection, Some([0x77; 32]), Some(&session)),
        // No session here, or another account's.
        (&i.connection, Some(scope), None),
        (&i.connection, Some(scope), Some(&stranger)),
    ] {
        assert_eq!(
            held_offer(
                i.storage.as_ref(),
                &i.recipient,
                connection,
                offered_for,
                use_scope
            )
            .await
            .unwrap(),
            None,
            "an ordinary delivery"
        );
    }
    let unsigned = DisclosureRequest {
        organization: i.organization(),
        site: Uuid::now_v7(),
        issuer: ISSUER.into(),
        client_id: "app".into(),
        redirect_uri: i.connection.callback.clone(),
        nonce: REPEAT.into(),
        state: "state-of-the-entry".into(),
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
        not_after: Timestamp::now().as_second() + 300,
        claims: vec![RequestedClaim {
            name: "given_name".into(),
            kind: ClaimKind::Data,
            level: ClaimLevel::Optional,
            subscription: ClaimSubscription::None,
            justification: None,
            requires_verification: false,
        }],
        held_disclosure: None,
        invitation: None,
    };
    let digest = held
        .condition(&ConditionContext {
            request: &unsigned,
            recipient: i.organization(),
        })
        .expect("a readable held answer");
    let offered = DisclosureRequest {
        held_disclosure: Some(digest),
        ..unsigned
    }
    .payload();
    let by_reference = |digest: [u8; 32]| {
        personal_at(subject, i.organization(), tree.root()).presentation_deciding(
            REPEAT,
            &i.connection.callback,
            serde_json::json!({}),
            serde_json::json!({
                "revision": 1,
                "complete": true,
                "reuse": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest),
            }),
        )
    };
    let reused = by_reference(digest);
    let substituted = by_reference([0x5a; 32]);

    // The copy kept: the reference completes from it.
    let again = run(pending(&reused, REPEAT, Some(&offered))).await.unwrap();
    assert!(again.presented().is_some_and(|p| p.by_reference));
    // Another answer than the offered one: refused, not restarted.
    let wrong = run(pending(&substituted, REPEAT, Some(&offered))).await;
    assert!(matches!(&wrong, Err(Refused::Presentation(_))), "{wrong:?}");

    // The copy replaced since the offer: a newer revision kept for the use.
    let (newer, newer_leaves) = profile_tree("Vasily", "+380501234567");
    let replacement = personal_at(subject, i.organization(), newer.root()).presentation_deciding(
        CHALLENGE,
        &i.connection.callback,
        serde_json::json!({
            "given_name": disclosed(&newer, "v1", "Vasily", &[0xa0; 32], 0, &newer_leaves[0]),
        }),
        serde_json::json!({ "revision": 2, "complete": true }),
    );
    let replaced = run(pending(&replacement, CHALLENGE, None)).await.unwrap();
    keep_disclosure(
        i.storage.as_ref(),
        reference,
        &replaced.presented().unwrap(),
    )
    .await
    .unwrap();
    let lost = run(pending(&reused, REPEAT, Some(&offered))).await;
    // Lost: no field is proven, the existing account is named for a repeat
    // of what already committed, and nothing is created.
    assert!(
        matches!(&lost, Err(Refused::HeldAnswerLost(Some(l))) if l.record.profile.id == reference),
        "{lost:?}"
    );
    // The issuer's token names another subject, who holds no copy here,
    // while the presentation and its reference are this holder's: another
    // identity is refused, never taken for a lost copy and restarted.
    let other = admit(
        i.storage.as_ref(),
        &i.recipient,
        i.issuer.recipient_org,
        &i.connection,
        Uuid::now_v7(),
        Pending {
            presentation: Some(&reused),
            issuer_site: None,
            challenge: REPEAT,
            verifier_context: &i.connection.callback,
            claims: &claims,
            condition: Some(&offered),
            use_scope: Some(scope),
            registration_enabled: true,
            invitation: None,
        },
        SystemTime::now(),
    )
    .await;
    assert!(matches!(&other, Err(Refused::AnotherIdentity)), "{other:?}");
    // A wrong reference stays a refusal after the copy changed.
    let wrong = run(pending(&substituted, REPEAT, Some(&offered))).await;
    assert!(matches!(&wrong, Err(Refused::Presentation(_))), "{wrong:?}");
}

/// The same passport statement naming `source` as its organization.
trait WithSource {
    fn with_source(self, source: Option<Uuid>) -> Self;
}

impl WithSource for Passport {
    fn with_source(mut self, source: Option<Uuid>) -> Self {
        self.source_org = source;
        self
    }
}

// An organization that admits no outside identity refuses one before
// anything is verified, and one that admits them refuses a sign-in that
// brings only the issuer's token, without the holder's presentation.
// Neither leaves a record. Bug prevented: an account created here for
// anyone the issuer signs in, on the issuer's word alone.
#[tokio::test]
async fn nothing_is_admitted_without_settings_or_presentation() {
    let i = installed(ConnectionOwner::Administration, None).await;
    let subject = binding(1);
    let jws = i.present(&personal(subject, i.organization()));

    let closed = i.admit(subject, Some(&jws)).await;
    assert!(matches!(closed, Err(Refused::NotAdmitted)), "{closed:?}");

    i.settings(true, true, &[]).await;
    let bare = i.admit(subject, None).await;
    assert!(matches!(bare, Err(Refused::NoPresentation)), "{bare:?}");
    assert!(!bare.unwrap_err().retryable());
    assert_eq!(i.recorded(subject).await, None);
}

// A visitor with a Personal Profile is admitted only while the Personal
// setting is on, on their own presentation for this very sign-in and as the
// identity the issuer signed in. The first admitted entry creates the
// record, the same one on the next entry. Bug prevented: a presentation
// made for another sign-in or of another identity being accepted, or a
// record per entry.
#[tokio::test]
async fn an_admission_holds_its_session_to_the_settings_it_read() {
    // Bug prevented: an identity admitted under settings an administrator
    // has since tightened still got its session, because nothing tied the
    // session commit to the settings the admission was decided on.
    let i = installed(ConnectionOwner::Administration, None).await;
    let subject = binding(1);
    let jws = i.present(&personal(subject, i.organization()));
    i.settings(true, false, &[]).await;
    let first = i.fence_of(subject, &jws).await;
    assert!(
        matches!(first, Some(ActorFence::LoginPolicy { .. })),
        "{first:?}"
    );
    // Unchanged settings, the same fence.
    assert_eq!(i.fence_of(subject, &jws).await, first);
    // A settings write moves it on: a session decided on `first` no longer
    // commits.
    i.settings(true, true, &[OrgId::generate()]).await;
    let second = i.fence_of(subject, &jws).await;
    assert!(second.is_some());
    assert_ne!(second, first);
}

// An entry whose connection an administrator disabled, changed or removed
// after the entry used it admits nobody, and the change moves the epoch a
// session decided before it is fenced on. Bug prevented: a return already
// in flight completing a session through a connection that was withdrawn
// while its code was being exchanged.
#[tokio::test]
async fn a_withdrawn_connection_admits_nobody() {
    let i = installed(ConnectionOwner::Administration, None).await;
    let subject = binding(1);
    let jws = i.present(&personal(subject, i.organization()));
    i.settings(true, false, &[]).await;
    let before = i.fence_of(subject, &jws).await;

    let mut disabled = i.connection.clone();
    disabled.enabled = false;
    assert!(
        i.storage
            .update_entry_connection(&disabled, audit())
            .await
            .unwrap()
    );
    let refused = i.admit(subject, Some(&jws)).await;
    assert!(
        matches!(refused, Err(Refused::ConnectionChanged)),
        "{refused:?}"
    );
    assert!(!refused.unwrap_err().retryable());
    assert_ne!(
        i.storage
            .export_login_policy_epoch()
            .await
            .unwrap()
            .map(|epoch| ActorFence::LoginPolicy { epoch }),
        before
    );

    assert!(
        i.storage
            .remove_entry_connection(i.connection.handle, 1, audit())
            .await
            .unwrap()
    );
    let removed = i.admit(subject, Some(&jws)).await;
    assert!(
        matches!(removed, Err(Refused::ConnectionChanged)),
        "{removed:?}"
    );
}

#[tokio::test]
async fn a_personal_profile_is_admitted_by_its_setting() {
    let i = installed(ConnectionOwner::Administration, None).await;
    let subject = binding(1);
    let issued = personal(subject, i.organization());
    let jws = i.present(&issued);

    // Only other organizations' employees are admitted.
    i.settings(false, true, &[OrgId::generate()]).await;
    let other_kind = i.admit(subject, Some(&jws)).await;
    assert!(
        matches!(other_kind, Err(Refused::NotAdmitted)),
        "{other_kind:?}"
    );

    i.settings(true, false, &[]).await;
    let replayed = issued.presentation("another-sign-in", &i.connection.callback);
    let refused = i.admit(subject, Some(&replayed)).await;
    assert!(
        matches!(refused, Err(Refused::Presentation(_))),
        "{refused:?}"
    );
    let elsewhere = issued.presentation(CHALLENGE, "https://sid.example.com/other/callback");
    let refused = i.admit(subject, Some(&elsewhere)).await;
    assert!(
        matches!(refused, Err(Refused::Presentation(_))),
        "{refused:?}"
    );
    let another = i.admit(Uuid::now_v7(), Some(&jws)).await;
    assert!(
        matches!(another, Err(Refused::AnotherIdentity)),
        "{another:?}"
    );
    assert_eq!(i.recorded(subject).await, None);

    let first = i.admit(subject, Some(&jws)).await.unwrap();
    assert!(first.created);
    assert_eq!(first.profile.profile_type, ProfileType::Federated);
    assert!(first.profile.roles.is_empty());
    assert_eq!(i.recorded(subject).await, Some(first.profile.id));
    let again = i.admit(subject, Some(&jws)).await.unwrap();
    assert!(!again.created);
    assert_eq!(again.profile.id, first.profile.id);
}

// An employee of organization A signs in at recipient B with the Corporate
// Profile A issued. B admits them only while its settings admit other
// organizations' Corporate Profiles and name A among them. Withdrawing A
// refuses the next entry and keeps the record; a passport A revoked is
// refused though A is named. Bug prevented: the Personal setting admitting
// another company's employee, the kind switch alone admitting every
// organization, an organization B named admitting one it did not, or a
// revoked passport signing in.
#[tokio::test]
async fn another_organizations_corporate_profile_is_admitted_by_its_setting() {
    let i = installed(ConnectionOwner::Administration, None).await;
    let a = org(0);
    let subject = binding(1);
    let issued = corporate(a.into(), subject, i.organization());
    let jws = i.present(&issued);

    // The status A publishes is not held yet: not decided, and retryable.
    i.settings(false, true, &[a]).await;
    let undecided = i.admit(subject, Some(&jws)).await;
    assert!(
        matches!(undecided, Err(Refused::Unavailable(_))),
        "{undecided:?}"
    );
    assert!(undecided.unwrap_err().retryable());
    i.status(a, 1, &[]).await;

    // Visitors with a Personal Profile are admitted; employees of other
    // organizations are not, although A is named.
    i.settings(true, false, &[a]).await;
    let other_kind = i.admit(subject, Some(&jws)).await;
    assert!(
        matches!(other_kind, Err(Refused::NotAdmitted)),
        "{other_kind:?}"
    );
    // Other organizations' employees are admitted, and nobody is named.
    i.settings(true, true, &[]).await;
    let nobody_named = i.admit(subject, Some(&jws)).await;
    assert!(
        matches!(nobody_named, Err(Refused::NotAdmitted)),
        "{nobody_named:?}"
    );
    // Another organization is named, not A.
    i.settings(true, true, &[OrgId::generate()]).await;
    let not_this_one = i.admit(subject, Some(&jws)).await;
    assert!(
        matches!(not_this_one, Err(Refused::NotAdmitted)),
        "{not_this_one:?}"
    );
    assert_eq!(i.recorded(subject).await, None);

    // A is named beside another organization; Personal Profiles are not
    // admitted, which decides nothing here.
    i.settings(false, true, &[OrgId::generate(), a]).await;
    let first = i.admit(subject, Some(&jws)).await.unwrap();
    assert!(first.created);
    assert_eq!(first.profile.profile_type, ProfileType::Federated);
    assert_eq!(i.recorded(subject).await, Some(first.profile.id));

    // A is no longer named, the kind still on: the record stays, the next
    // entry is refused.
    i.settings(false, true, &[]).await;
    let withdrawn = i.admit(subject, Some(&jws)).await;
    assert!(
        matches!(withdrawn, Err(Refused::NotAdmitted)),
        "{withdrawn:?}"
    );
    assert_eq!(i.recorded(subject).await, Some(first.profile.id));
    // Named again: the same record signs in.
    i.settings(false, true, &[a]).await;
    assert_eq!(
        i.admit(subject, Some(&jws)).await.unwrap().profile.id,
        first.profile.id
    );

    // A revokes the passport: refused, and not for a retry.
    i.status(a, 2, &[PASSPORT_SERIAL]).await;
    let revoked = i.admit(subject, Some(&jws)).await;
    assert!(
        matches!(revoked, Err(Refused::Presentation(_))),
        "{revoked:?}"
    );
    assert!(!revoked.unwrap_err().retryable());
}

// A recovered site's saved settings admit neither a Personal Profile nor
// another organization's Corporate Profile until its administrator confirms
// them, though both kinds are switched on and the organization is named;
// settings the platform did not accept keep admitting both. Bug prevented:
// an ordinary save at a recovered site reopening federated sign-in before
// its admission is compared with what the platform holds, or a publication
// the platform refused closing an open entry.
#[tokio::test]
async fn a_recovered_site_admits_nobody_until_its_settings_are_confirmed() {
    let i = installed(ConnectionOwner::Administration, None).await;
    let a = org(0);
    let visitor = binding(1);
    let employee = binding(2);
    let personal_jws = i.present(&personal(visitor, i.organization()));
    let corporate_jws = i.present(&corporate(a.into(), employee, i.organization()));
    i.status(a, 1, &[]).await;

    i.settings(true, true, &[a]).await;
    i.waiting(sid_core::models::ComparisonReason::Recovered)
        .await;
    for (subject, jws) in [(visitor, &personal_jws), (employee, &corporate_jws)] {
        let refused = i.admit(subject, Some(jws)).await;
        assert!(matches!(refused, Err(Refused::NotAdmitted)), "{refused:?}");
        assert_eq!(i.recorded(subject).await, None);
    }

    i.settings(true, true, &[a]).await;
    i.waiting(sid_core::models::ComparisonReason::NotAccepted)
        .await;
    for (subject, jws) in [(visitor, &personal_jws), (employee, &corporate_jws)] {
        assert!(i.admit(subject, Some(jws)).await.unwrap().created);
    }
}

// A connection registered for organization A brings in A's Corporate
// Profiles only: an employee of C presenting through it is refused though
// the settings name C too, and a visitor's Personal Profile stays the
// settings' decision. Bug prevented: any issuer the installation is
// registered at signing in the employees of every organization the
// recipient admits.
#[tokio::test]
async fn a_connection_of_one_organization_brings_in_no_other() {
    let (a, c) = (org(0), org(2));
    let i = installed(ConnectionOwner::Administration, Some(a)).await;
    i.settings(true, true, &[a, c]).await;
    i.status(a, 1, &[]).await;
    i.status(c, 1, &[]).await;

    let of_c = binding(2);
    let jws = i.present(&corporate(c.into(), of_c, i.organization()));
    let refused = i.admit(of_c, Some(&jws)).await;
    assert!(
        matches!(refused, Err(Refused::AnotherSource)),
        "{refused:?}"
    );
    assert_eq!(i.recorded(of_c).await, None);

    let of_a = binding(3);
    let jws = i.present(&corporate(a.into(), of_a, i.organization()));
    assert!(i.admit(of_a, Some(&jws)).await.unwrap().created);

    let visitor = binding(4);
    let jws = i.present(&personal(visitor, i.organization()));
    assert!(i.admit(visitor, Some(&jws)).await.unwrap().created);
}

// One Corporate Profile of A, presented through the platform and then
// through A's own installation, each entry with its own connection, answer
// and passport check, ends at one record; suspending it holds over both
// routes, and turning A's connection off closes that route alone. Another
// organization's passport naming the same Binding, or a Personal one, is
// refused and leaves the record as it was. Bug prevented: the second route
// refused as another account's subject, or accounts linked by a bare
// subject.
#[tokio::test]
async fn one_corporate_profile_is_one_record_over_both_routes() {
    let (a, c) = (org(0), org(2));
    let i = installed(ConnectionOwner::Administration, None).await;
    i.settings(true, true, &[a, c]).await;
    i.status(a, 1, &[]).await;
    i.status(c, 1, &[]).await;
    let handle = EntryHandle::generate();
    let direct = EntryConnection {
        handle,
        issuer: "https://a.sid.example.com/i/0123456789abcdef0123456789abcdef".into(),
        source: Some(a),
        callback: format!(
            "{}/auth/federation/{handle}/callback",
            i.issuer.canonical_url
        ),
        ..i.connection.clone()
    };
    i.storage
        .create_entry_connection(&direct, audit())
        .await
        .unwrap();
    let subject = binding(1);
    let enter = async |connection: &EntryConnection, issued: Issued| {
        let jws = issued.presentation(CHALLENGE, &connection.callback);
        admit(
            i.storage.as_ref(),
            &i.recipient,
            i.issuer.recipient_org,
            connection,
            subject,
            Pending {
                presentation: Some(&jws),
                issuer_site: None,
                challenge: CHALLENGE,
                verifier_context: &connection.callback,
                claims: &[],
                condition: None,
                use_scope: None,
                registration_enabled: true,
                invitation: None,
            },
            SystemTime::now(),
        )
        .await
        .map(|admitted| admitted.record)
    };
    let of_a = || corporate(a.into(), subject, i.organization());

    let first = enter(&i.connection, of_a()).await.unwrap();
    assert!(first.created);
    let second = enter(&direct, of_a()).await.unwrap();
    assert!(!second.created);
    assert_eq!(second.assignment, first.assignment);

    for stranger in [
        corporate(c.into(), subject, i.organization()),
        personal(subject, i.organization()),
    ] {
        let refused = enter(&i.connection, stranger).await;
        assert!(
            matches!(refused, Err(Refused::AnotherSource)),
            "{refused:?}"
        );
    }

    let mut suspended = first.profile.clone();
    suspended.status = sid_core::models::ProfileStatus::Suspended;
    assert!(i.storage.update_profile(&suspended, audit()).await.unwrap());
    for connection in [&i.connection, &direct] {
        let kept = enter(connection, of_a()).await.unwrap();
        assert_eq!(kept.profile.id, first.profile.id);
        assert!(!kept.profile.status.can_authenticate());
    }

    let off = EntryConnection {
        enabled: false,
        ..direct.clone()
    };
    assert!(
        i.storage
            .update_entry_connection(&off, audit())
            .await
            .unwrap()
    );
    let closed = enter(&direct, of_a()).await;
    assert!(
        matches!(closed, Err(Refused::ConnectionChanged)),
        "{closed:?}"
    );
    assert_eq!(
        enter(&i.connection, of_a()).await.unwrap().assignment,
        first.assignment
    );
}

/// A returned entry as the engine hands it over.
fn returned(i: &Installed, subject: &str, presentation: Option<Vec<u8>>) -> Returned {
    use sid_core::models::session::AcceptedEvidence;
    Returned {
        subject: subject.to_owned(),
        evidence: AcceptedEvidence {
            acr: None,
            amr: vec!["pwd".into()],
            auth_time: Timestamp::now(),
        },
        continuation: format!("{}/oauth2/authorize?client_id=app", i.issuer.canonical_url),
        requested: Default::default(),
        operation: "operation".into(),
        deadline: Timestamp::now() + jiff::SignedDuration::from_mins(5),
        presentation,
        issuer_site: None,
        challenge: CHALLENGE.into(),
        verifier_context: i.connection.callback.clone(),
        condition: None,
        signed: None,
        invitation_confirmation: None,
    }
}

// A subject the organization assigned to one of its own Profiles signs in
// as that Profile through the provisioned authority, on the issuer's
// evidence alone. The same assignment reached through a connection an
// administrator registered resolves nothing: that entry is an outside
// identity's and needs its presentation. Bug prevented: an administrator's
// connection to some issuer signing in the organization's own Profiles.
#[tokio::test]
async fn own_profiles_resolve_only_through_the_provisioned_authority() {
    use sid_core::models::{
        NewRegistration, Principal, Profile, RegistrationTarget, SourceRecording,
    };
    let provisioned = installed(ConnectionOwner::Provisioning, None).await;
    let subject = binding(1);
    let profile = Profile::new(Some("employee"));
    let registration = NewRegistration {
        principal: Principal::new_federated_subject(profile.id, ISSUER, &subject.to_string()),
        profile: profile.clone(),
        email: None,
        phone: None,
        credential: None,
        source: None,
        target: RegistrationTarget::NewProfile,
        history: None,
        enrollment: None,
        source_recording: SourceRecording::AsGiven,
        webauthn_user_handle: None,
    };
    provisioned
        .storage
        .register_profile(&registration, audit())
        .await
        .unwrap();
    let subject = subject.to_string();
    let (own, _) = resolved(&provisioned, &provisioned.connection, &subject)
        .await
        .unwrap();
    assert_eq!(own.id, profile.id);

    // The same store and subject, through an administrator's connection.
    let mut administered = provisioned.connection.clone();
    administered.owner = ConnectionOwner::Administration;
    provisioned.settings(true, true, &[]).await;
    let outside = resolved(&provisioned, &administered, &subject).await;
    assert!(
        matches!(outside, Err(Refused::NoPresentation)),
        "{outside:?}"
    );

    // A subject that is no Binding signs nobody in.
    let malformed = resolved(&provisioned, &provisioned.connection, "not-a-binding").await;
    assert!(
        matches!(malformed, Err(Refused::NoBinding)),
        "{malformed:?}"
    );
}

/// What the entry of `subject` returned through `connection`, bringing no
/// presentation, resolves to.
async fn resolved(
    i: &Installed,
    connection: &EntryConnection,
    subject: &str,
) -> Result<(Profile, PrincipalAssignmentFence), Refused> {
    resolve(
        i.storage.as_ref(),
        &i.recipient,
        &i.issuer,
        connection,
        &returned(i, subject, None),
        None,
        true,
        SystemTime::now(),
    )
    .await
    .map(|resolved| (resolved.profile, resolved.assignment))
}
