// SPDX-License-Identifier: AGPL-3.0-only
//! Browser authorization operations (authz/consent-flow.md, decision,
//! persistence and continuation): one decision per reviewed revision, the
//! consent it grants committed with it, at most one code per operation, and
//! the same outcome on every replica racing on it.

use jiff::{SignedDuration as Duration, Timestamp};
use sid_core::Error;
use sid_core::models::consent::{
    ClaimRequest, ClaimType, ConsentMode, ConsentRecord, ConsentStatus, DisclosedValue,
};
use sid_core::models::session::AuthLevel;
use sid_core::models::{
    AuthorizationCode, AuthorizationDecision, AuthorizationOperation, AuthorizationOperationId,
    AuthorizationStatus, ClaimChoice, ClaimSharing, CompletionOutcome, DecisionOutcome,
    InvitationDecision, Session, SessionId,
};
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

use super::application::{grant_resource, instance_issuer};
use super::{create_test_profile, create_test_session, test_audit};

/// A stored operation awaiting consent, through a stored session of a new
/// profile, with that session.
async fn awaiting(backend: &dyn StorageBackend) -> (AuthorizationOperation, Session) {
    let profile = create_test_profile("authorization");
    backend
        .create_profile(&profile, test_audit())
        .await
        .unwrap();
    awaiting_for(backend, profile.id).await
}

/// A stored operation awaiting consent through a stored session of the
/// stored Profile `profile`, with that session.
async fn awaiting_for(
    backend: &dyn StorageBackend,
    profile: sid_core::models::ProfileId,
) -> (AuthorizationOperation, Session) {
    let profile = sid_core::models::Profile {
        id: profile,
        ..create_test_profile("authorization")
    };
    let mut session = create_test_session(profile.id);
    session.amr = vec!["pwd".into()];
    session.assurance_level = AuthLevel::Basic;
    backend
        .create_session(&session, test_audit())
        .await
        .unwrap();
    let now = Timestamp::now();
    let client = super::stored_oauth2_client(backend, "rp").await;
    let operation = AuthorizationOperation {
        id: AuthorizationOperationId::generate(),
        issuer_id: instance_issuer(backend).await,
        client_id: client.client_id,
        redirect_uri: "https://rp.sid.example.com/callback".into(),
        response_type: "code".into(),
        state: Some("state-1".into()),
        code_challenge: Some("challenge".into()),
        code_challenge_method: Some("S256".into()),
        nonce: Some("nonce-1".into()),
        resource_id: grant_resource(backend).await,
        scopes: vec!["openid".into(), "read".into()],
        acr_values: Some("urn:sid:acr:mfa".into()),
        claim_requests: vec![
            ClaimRequest::demanded("email", ClaimType::Data, "Receipts are sent there."),
            ClaimRequest::optional("phone", ClaimType::Data),
        ],
        // A federation site's signed request, kept apart from the review.
        site_request: Some(vec![ClaimRequest::optional("phone", ClaimType::Data)]),
        // The answer the site holds, as its request named it.
        held_disclosure: Some([5; 32]),
        // The invitation it named, with the digest that request had.
        requested_invitation: Some(sid_core::models::RequestedInvitation {
            invitation: Uuid::now_v7(),
            request: [6; 32],
        }),
        // And one of this installation, kept apart from it.
        invitation: Some(sid_core::models::InviteId::generate()),
        session_id: session.id,
        profile_id: profile.id,
        status: AuthorizationStatus::AwaitingConsent,
        revision: 0,
        decision: None,
        created_at: now,
        expires_at: AuthorizationOperation::expiry_from(now),
        decided_at: None,
    };
    backend
        .create_authorization_operation(&operation, test_audit())
        .await
        .unwrap();
    (operation, session)
}

fn approve() -> AuthorizationDecision {
    AuthorizationDecision::Approve {
        disclosed_only: Vec::new(),
        absent: Vec::new(),
        presented: Vec::new(),
        attested: Vec::new(),
        // Read back as decided: the code is issued from the stored decision.
        invitation: InvitationDecision::Accepted,
        choices: vec![
            ClaimChoice {
                name: "email".into(),
                claim_type: ClaimType::Data,
                sharing: ClaimSharing::Subscribed,
                disclosed: Some(DisclosedValue {
                    value: "alice@sid.example.com".into(),
                    verified: Some(true),
                }),
                // The verified form, kept with the grant it leaves.
                requires_verification: true,
            },
            ClaimChoice {
                name: "phone".into(),
                claim_type: ClaimType::Data,
                sharing: ClaimSharing::None,
                disclosed: None,
                requires_verification: false,
            },
        ],
    }
}

/// What the review of an [`awaiting`] operation showed: its Profile has no
/// contacts, so neither requested claim had a value.
fn reviewed() -> Vec<(String, Option<DisclosedValue>)> {
    vec![("email".into(), None), ("phone".into(), None)]
}

/// The code the issuer issues on completing `operation`, authorized by
/// `session`.
fn code(operation: &AuthorizationOperation, session: &Session) -> AuthorizationCode {
    AuthorizationCode {
        code_hash: Uuid::now_v7().as_bytes().to_vec(),
        profile_id: operation.profile_id,
        client_id: operation.client_id.clone(),
        redirect_uri: operation.redirect_uri.clone(),
        scopes: operation.scopes.clone(),
        resource: operation.resource_id,
        code_challenge: operation.code_challenge.clone(),
        nonce: operation.nonce.clone(),
        authentication: session.grant_authentication(),
        expires_at: Timestamp::now() + Duration::from_mins(5),
        created_at: Timestamp::now(),
        used: false,
        session_id: None,
        presentation: None,
        issuer_site: None,
        invitation_confirmation: None,
        own_use: None,
        invitation: None,
    }
}

/// An operation reads back as stored, and a create never replaces one.
pub async fn test_authorization_operation_roundtrip(backend: &dyn StorageBackend) {
    let (operation, _) = awaiting(backend).await;
    let stored = backend
        .authorization_operation(operation.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.id, operation.id);
    assert_eq!(stored.client_id, operation.client_id);
    assert_eq!(stored.redirect_uri, operation.redirect_uri);
    assert_eq!(stored.state, operation.state);
    assert_eq!(stored.code_challenge, operation.code_challenge);
    assert_eq!(
        stored.code_challenge_method,
        operation.code_challenge_method
    );
    assert_eq!(stored.nonce, operation.nonce);
    assert_eq!(stored.resource_id, operation.resource_id);
    assert_eq!(stored.scopes, operation.scopes);
    assert_eq!(stored.acr_values, operation.acr_values);
    assert_eq!(stored.claim_requests, operation.claim_requests);
    assert_eq!(stored.site_request, operation.site_request);
    assert_eq!(stored.held_disclosure, operation.held_disclosure);
    assert_eq!(stored.requested_invitation, operation.requested_invitation);
    assert_eq!(stored.invitation, operation.invitation);
    assert_eq!(stored.session_id, operation.session_id);
    assert_eq!(stored.profile_id, operation.profile_id);
    assert_eq!(stored.status, AuthorizationStatus::AwaitingConsent);
    assert_eq!(stored.revision, 0);
    assert!(stored.decision.is_none());

    let mut again = operation.clone();
    again.scopes = vec!["admin".into()];
    let err = backend
        .create_authorization_operation(&again, test_audit())
        .await
        .expect_err("a create over an existing operation");
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
    assert!(
        backend
            .authorization_operation(AuthorizationOperationId::generate())
            .await
            .unwrap()
            .is_none()
    );
}

/// An approval commits with the consent it grants: the operation's scopes
/// for its resource and only the claims shared, in their modes. A repeat
/// replays without granting again; another decision or revision conflicts.
pub async fn test_approval_commits_its_consent(backend: &dyn StorageBackend) {
    let (operation, session) = awaiting(backend).await;
    let now = Timestamp::now();

    let recorded = backend
        .decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &approve(),
            &reviewed(),
            None,
            None,
            now,
            test_audit(),
        )
        .await
        .unwrap();
    let DecisionOutcome::Recorded(decided) = recorded else {
        panic!("expected a recorded decision, got {recorded:?}");
    };
    assert_eq!(decided.status, AuthorizationStatus::Approved);
    assert_eq!(decided.revision, 1);
    assert_eq!(decided.decision, Some(approve()));

    let consent = backend
        .get_consent_by_client(operation.profile_id, &operation.client_id)
        .await
        .unwrap()
        .expect("the approval's consent");
    assert_eq!(consent.status, ConsentStatus::Active);
    // The approval shares email with its updates, which a request preferring
    // updates admits.
    let email = ClaimRequest {
        subscription: sid_core::models::ClaimSubscription::Preferred,
        ..ClaimRequest::required("email", ClaimType::Data)
    };
    let phone = ClaimRequest::required("phone", ClaimType::Data);
    assert!(consent.covers(operation.resource_id, &operation.scopes, &[&email]));
    assert!(!consent.covers(operation.resource_id, &operation.scopes, &[&phone]));
    // The disclosure is the reviewed value, read back exactly as approved;
    // the refused phone is recorded without a value.
    let email = consent
        .grants
        .iter()
        .find(|g| g.claim_name == "email")
        .unwrap();
    assert_eq!(
        email.disclosed,
        Some(DisclosedValue {
            value: "alice@sid.example.com".into(),
            verified: Some(true),
        })
    );
    // Each grant keeps the form the holder decided: the email as a verified
    // value, the refused phone as a bare one, so a later request for the
    // other form is decided again rather than read as refused.
    assert!(email.requires_verification);
    let phone = consent
        .grants
        .iter()
        .find(|g| g.claim_name == "phone")
        .unwrap();
    assert!(!phone.is_active() && phone.disclosed.is_none());
    assert!(!phone.requires_verification);

    let replay = backend
        .decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &approve(),
            &reviewed(),
            None,
            None,
            now,
            test_audit(),
        )
        .await
        .unwrap();
    assert!(
        matches!(replay, DecisionOutcome::Replayed(ref op) if op.revision == 1),
        "{replay:?}"
    );
    let after = backend
        .get_consent_by_client(operation.profile_id, &operation.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.grants, consent.grants);
    assert_eq!(after.scope_grants, consent.scope_grants);

    for (revision, decision) in [(0, AuthorizationDecision::Deny), (1, approve())] {
        assert_eq!(
            backend
                .decide_authorization_operation(
                    operation.id,
                    session.id,
                    revision,
                    &decision,
                    &reviewed(),
                    None,
                    None,
                    now,
                    test_audit()
                )
                .await
                .unwrap(),
            DecisionOutcome::Conflict
        );
    }
}

/// An approval commits only over the values its review showed, read again
/// inside the commit: a primary email added after the review makes it stale
/// and nothing is written. A decision already recorded is replayed without
/// reading the Profile again, so a later edit does not undo its answer.
pub async fn test_approval_of_changed_values_is_stale(backend: &dyn StorageBackend) {
    let (operation, session) = awaiting(backend).await;
    let now = Timestamp::now();
    let add_email = |address: &'static str| {
        let at = Timestamp::now();
        sid_core::models::ProfileEmail {
            id: sid_core::models::ProfileEmailId::new(),
            profile_id: operation.profile_id,
            email: format!("{address}-{}@sid.example.com", Uuid::now_v7().simple()),
            label: sid_core::models::EmailLabel::Personal,
            custom_label: None,
            is_primary: true,
            verified: false,
            verified_at: None,
            code_confirmed_at: None,
            created_at: at,
            updated_at: at,
        }
    };
    backend
        .create_profile_email(&add_email("late"), test_audit())
        .await
        .unwrap();
    assert_eq!(
        backend
            .decide_authorization_operation(
                operation.id,
                session.id,
                0,
                &approve(),
                &reviewed(),
                None,
                None,
                now,
                test_audit(),
            )
            .await
            .unwrap(),
        DecisionOutcome::Stale
    );
    let stored = backend
        .authorization_operation(operation.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, AuthorizationStatus::AwaitingConsent);
    assert!(
        backend
            .get_consent_by_client(operation.profile_id, &operation.client_id)
            .await
            .unwrap()
            .is_none()
    );

    let (operation, session) = awaiting(backend).await;
    let recorded = backend
        .decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &approve(),
            &reviewed(),
            None,
            None,
            now,
            test_audit(),
        )
        .await
        .unwrap();
    assert!(
        matches!(recorded, DecisionOutcome::Recorded(_)),
        "{recorded:?}"
    );
    let mut later = add_email("later");
    later.profile_id = operation.profile_id;
    backend
        .create_profile_email(&later, test_audit())
        .await
        .unwrap();
    assert!(matches!(
        backend
            .decide_authorization_operation(
                operation.id,
                session.id,
                0,
                &approve(),
                &reviewed(),
                None,
                None,
                now,
                test_audit(),
            )
            .await
            .unwrap(),
        DecisionOutcome::Replayed(_)
    ));
}

/// A local Federated reference record of a fresh outside identity, keeping
/// `email` as the whole disclosure of revision 1.
async fn federated_reference(
    backend: &dyn StorageBackend,
    email: &str,
) -> sid_core::models::ProfileId {
    use sid_core::models::admitted_disclosure::{AdmittedDisclosure, AdmittedValue};
    let mut profile = sid_core::models::Profile::new(None::<&str>);
    profile.profile_type = sid_core::models::ProfileType::Federated;
    let principal = sid_core::models::Principal::new_federated_subject(
        profile.id,
        &format!(
            "https://issuer{}.sid.example.com/i/r",
            Uuid::now_v7().simple()
        ),
        &Uuid::now_v7().to_string(),
    );
    backend
        .register_profile(
            &sid_core::models::NewRegistration {
                profile: profile.clone(),
                principal,
                email: None,
                phone: None,
                credential: None,
                source: None,
                target: sid_core::models::RegistrationTarget::NewProfile,
                history: None,
                enrollment: None,
                source_recording: sid_core::models::SourceRecording::AsGiven,
                webauthn_user_handle: None,
            },
            test_audit(),
        )
        .await
        .unwrap();
    let kept = AdmittedDisclosure {
        local_reference: profile.id,
        revision: 1,
        complete: true,
        root: [1; 32],
        assurance: 0,
        values: vec![AdmittedValue {
            schema_version: "v1".into(),
            name: "email".into(),
            value: Some(email.into()),
            verification: None,
            evidence: Default::default(),
        }],
        decisions: Vec::new(),
        source: None,
    };
    assert!(
        backend
            .set_admitted_disclosure(&kept, None, test_audit())
            .await
            .unwrap()
    );
    profile.id
}

/// An admitted outside identity's decision is judged on the disclosure its
/// identity proved, read again inside the commit, and on nothing local: a
/// contact held on the reference record is never mixed in, and a disclosure
/// kept after the review makes the approval stale. Bug prevented: a local
/// contact shown or granted as the outside identity's value, or an approval
/// of a value the identity no longer discloses.
pub async fn test_an_admitted_identitys_decision_reads_its_kept_disclosure(
    backend: &dyn StorageBackend,
) {
    let kept = format!("kept-{}@sid.example.com", Uuid::now_v7().simple());
    let reference = federated_reference(backend, &kept).await;
    let shown = || {
        vec![
            (
                "email".to_owned(),
                Some(DisclosedValue {
                    value: kept.clone(),
                    verified: None,
                }),
            ),
            ("phone".to_owned(), None),
        ]
    };
    let approve_kept = AuthorizationDecision::Approve {
        disclosed_only: Vec::new(),
        absent: Vec::new(),
        presented: Vec::new(),
        attested: Vec::new(),
        invitation: InvitationDecision::NotDelivered,
        choices: vec![
            ClaimChoice {
                name: "email".into(),
                claim_type: ClaimType::Data,
                sharing: ClaimSharing::Subscribed,
                disclosed: Some(DisclosedValue {
                    value: kept.clone(),
                    verified: None,
                }),
                requires_verification: false,
            },
            ClaimChoice {
                name: "phone".into(),
                claim_type: ClaimType::Data,
                sharing: ClaimSharing::None,
                disclosed: None,
                requires_verification: false,
            },
        ],
    };

    // A contact held on the reference itself is not the identity's.
    let at = Timestamp::now();
    backend
        .create_profile_email(
            &sid_core::models::ProfileEmail {
                id: sid_core::models::ProfileEmailId::new(),
                profile_id: reference,
                email: format!("local-{}@sid.example.com", Uuid::now_v7().simple()),
                label: sid_core::models::EmailLabel::Personal,
                custom_label: None,
                is_primary: true,
                verified: true,
                verified_at: Some(at),
                code_confirmed_at: None,
                created_at: at,
                updated_at: at,
            },
            test_audit(),
        )
        .await
        .unwrap();
    let (operation, session) = awaiting_for(backend, reference).await;
    let recorded = backend
        .decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &approve_kept,
            &shown(),
            None,
            None,
            Timestamp::now(),
            test_audit(),
        )
        .await
        .unwrap();
    assert!(
        matches!(recorded, DecisionOutcome::Recorded(_)),
        "{recorded:?}"
    );
    let granted = backend
        .get_consent_by_client(reference, &operation.client_id)
        .await
        .unwrap()
        .unwrap();
    let email = granted
        .grants
        .iter()
        .find(|g| g.claim_name == "email")
        .unwrap();
    assert_eq!(email.disclosed.as_ref().map(|v| &v.value), Some(&kept));

    // A newer disclosure kept after the review: the approval is stale.
    let other = federated_reference(backend, &kept).await;
    let (operation, session) = awaiting_for(backend, other).await;
    let held = backend.admitted_disclosure(other).await.unwrap().unwrap();
    let newer = sid_core::models::admitted_disclosure::AdmittedDisclosure {
        revision: 2,
        values: Vec::new(),
        ..held.clone()
    };
    assert!(
        backend
            .set_admitted_disclosure(&newer, Some(&held), test_audit())
            .await
            .unwrap()
    );
    assert_eq!(
        backend
            .decide_authorization_operation(
                operation.id,
                session.id,
                0,
                &approve_kept,
                &shown(),
                None,
                None,
                Timestamp::now(),
                test_audit(),
            )
            .await
            .unwrap(),
        DecisionOutcome::Stale
    );
}

/// A holder's decision verified outside an authorization operation commits
/// its replacement one revision on, only over the revision it reviewed: the
/// same decision repeated after its commit is replayed without a write, so a
/// lost reply is recognised rather than refused; another decision over the
/// same revision, or a late repeat once a later replacement landed, is stale
/// and restores nothing; of two decisions racing over one revision exactly
/// one commits. Bug prevented: a retried coordinated use failing on its own
/// commit, a late one overwriting a newer disclosure, or two concurrent uses
/// both committing.
pub async fn test_a_verified_decision_commits_its_binding_disclosure_once(
    backend: &dyn StorageBackend,
) {
    use sid_core::models::binding_disclosure::{
        BindingDisclosureDecisionId, BindingDisclosureReplacement, DisclosureCommit,
    };
    let (operation, _) = awaiting(backend).await;
    let profile = operation.profile_id;
    let recipient =
        sid_core::models::BindingScope::try_from(format!("org-{}", Uuid::now_v7().simple()))
            .unwrap();
    let at = |reviewed: u64, sealed: u8| BindingDisclosureReplacement {
        recipient: recipient.clone(),
        reviewed_revision: reviewed,
        source: vec![4, 5, 6],
        sealed: vec![sealed; 40],
        absent: Vec::new(),
    };
    // A value the holder saw that the Profile no longer holds.
    let changed = vec![(
        "given_name".to_owned(),
        Some(sid_core::models::DisclosedValue {
            value: format!("not-{}", Uuid::now_v7().simple()),
            verified: None,
        }),
    )];
    let commit_shown =
        |replacement: BindingDisclosureReplacement,
         by: BindingDisclosureDecisionId,
         shown: Vec<(String, Option<sid_core::models::DisclosedValue>)>| async move {
            backend
                .commit_binding_disclosure(
                    profile,
                    &replacement,
                    by,
                    &shown,
                    Timestamp::now(),
                    test_audit(),
                )
                .await
                .unwrap()
        };
    let commit = |replacement, by| commit_shown(replacement, by, Vec::new());
    let first = BindingDisclosureDecisionId(Uuid::now_v7());
    let other = BindingDisclosureDecisionId(Uuid::now_v7());

    // Reviewed over values that changed since: stale, nothing written.
    assert_eq!(
        commit_shown(at(0, 1), first, changed.clone()).await,
        DisclosureCommit::Stale
    );
    assert!(
        backend
            .approved_binding_disclosure(profile, &recipient)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(commit(at(0, 1), first).await, DisclosureCommit::Committed);
    // Its own commit is recognised before any value is compared.
    assert_eq!(
        commit_shown(at(0, 1), first, changed).await,
        DisclosureCommit::Replayed
    );
    assert_eq!(commit(at(0, 2), other).await, DisclosureCommit::Stale);
    let kept = backend
        .approved_binding_disclosure(profile, &recipient)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((kept.revision, kept.decided_by), (1, first));
    assert_eq!(kept.sealed, vec![1; 40]);

    assert_eq!(commit(at(1, 3), other).await, DisclosureCommit::Committed);
    // The first decision repeated late: neither its own commit any more
    // nor over the revision it reviewed.
    assert_eq!(commit(at(0, 1), first).await, DisclosureCommit::Stale);
    let kept = backend
        .approved_binding_disclosure(profile, &recipient)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((kept.revision, kept.decided_by), (2, other));

    let (left, right) = (
        BindingDisclosureDecisionId(Uuid::now_v7()),
        BindingDisclosureDecisionId(Uuid::now_v7()),
    );
    let (a, b) = tokio::join!(commit(at(2, 4), left), commit(at(2, 5), right));
    let mut outcomes = [a, b];
    outcomes.sort_by_key(|o| *o == DisclosureCommit::Committed);
    assert_eq!(
        outcomes,
        [DisclosureCommit::Stale, DisclosureCommit::Committed],
        "exactly one concurrent decision commits"
    );
    assert_eq!(
        backend
            .approved_binding_disclosure(profile, &recipient)
            .await
            .unwrap()
            .unwrap()
            .revision,
        3
    );
}

/// Source evidence signed for an approved revision is kept in that same
/// revision: its number, decision and time stay as they were. It is kept
/// only over exactly the sealed snapshot it was signed from: a second keeper
/// that read the same snapshot writes nothing, and once the revision was
/// replaced a late keeper changes nothing. Of two keepers at once one
/// writes. Bug prevented: evidence that bumps the revision as a new
/// approval, overwrites another keeper's, or lands on a replacing snapshot.
pub async fn test_disclosure_evidence_is_kept_in_its_own_revision(backend: &dyn StorageBackend) {
    use sid_core::models::binding_disclosure::{
        BindingDisclosureDecisionId, BindingDisclosureReplacement, DisclosureCommit,
        DisclosureEvidence,
    };
    let (operation, _) = awaiting(backend).await;
    let profile = operation.profile_id;
    let recipient =
        sid_core::models::BindingScope::try_from(format!("org-{}", Uuid::now_v7().simple()))
            .unwrap();
    let at = |reviewed: u64, sealed: u8| BindingDisclosureReplacement {
        recipient: recipient.clone(),
        reviewed_revision: reviewed,
        source: vec![4, 5, 6],
        sealed: vec![sealed; 40],
        absent: Vec::new(),
    };
    let first = BindingDisclosureDecisionId(Uuid::now_v7());
    assert_eq!(
        backend
            .commit_binding_disclosure(
                profile,
                &at(0, 1),
                first,
                &[],
                Timestamp::now(),
                test_audit()
            )
            .await
            .unwrap(),
        DisclosureCommit::Committed
    );
    let approved = backend
        .approved_binding_disclosure(profile, &recipient)
        .await
        .unwrap()
        .unwrap();
    let recipient = &recipient;
    let keep = |revision: u64,
                by: BindingDisclosureDecisionId,
                expected: Vec<u8>,
                sealed: Vec<u8>| async move {
        backend
            .keep_binding_disclosure_evidence(
                profile,
                recipient,
                &DisclosureEvidence {
                    revision,
                    decided_by: by,
                    expected: &expected,
                    sealed: &sealed,
                },
                test_audit(),
            )
            .await
            .unwrap()
    };
    let read = || async {
        backend
            .approved_binding_disclosure(profile, recipient)
            .await
            .unwrap()
            .unwrap()
    };

    assert!(keep(1, first, vec![1; 40], vec![7; 44]).await);
    let kept = read().await;
    assert_eq!(kept.sealed, vec![7; 44]);
    assert_eq!(
        (kept.revision, kept.decided_by, kept.updated_at),
        (1, first, approved.updated_at),
        "the evidence is no new approval"
    );

    // Signed from the snapshot as it was before: another keeper wrote first.
    assert!(!keep(1, first, vec![1; 40], vec![8; 44]).await);
    // Another decision or revision is not this approval.
    assert!(
        !keep(
            1,
            BindingDisclosureDecisionId(Uuid::now_v7()),
            vec![7; 44],
            vec![9; 44]
        )
        .await
    );
    assert!(!keep(2, first, vec![7; 44], vec![9; 44]).await);
    assert_eq!(read().await.sealed, vec![7; 44]);

    // Two keepers at once over the same snapshot: one writes.
    let (a, b) = tokio::join!(
        keep(1, first, vec![7; 44], vec![10; 48]),
        keep(1, first, vec![7; 44], vec![11; 48])
    );
    assert!(a ^ b, "exactly one keeper writes: {a} {b}");

    // Replaced: a late keeper of the earlier revision changes nothing.
    let current = read().await.sealed;
    let other = BindingDisclosureDecisionId(Uuid::now_v7());
    assert_eq!(
        backend
            .commit_binding_disclosure(
                profile,
                &at(1, 12),
                other,
                &[],
                Timestamp::now(),
                test_audit()
            )
            .await
            .unwrap(),
        DisclosureCommit::Committed
    );
    assert!(!keep(1, first, current, vec![13; 48]).await);
    let replaced = read().await;
    assert_eq!((replaced.revision, replaced.sealed), (2, vec![12; 40]));
}

/// An ended approval holds its revision and nothing it approved: no approval
/// is in force, no claim is held absent, no evidence is kept for it. The next
/// one is reviewed over that revision and commits the one after; the decision
/// that made the ended revision, repeated late, is stale and restores
/// nothing. The ended state moves between installations as one. Bug
/// prevented: a Profile's next holder presented under the former holder's
/// approval, or approving a revision the recipient already holds a newer one
/// than.
pub async fn test_an_ended_disclosure_keeps_only_its_revision(backend: &dyn StorageBackend) {
    use sid_core::models::binding_disclosure::{
        BindingDisclosure, BindingDisclosureDecisionId, BindingDisclosureReplacement,
        DisclosureCommit, DisclosureEvidence, EndedBindingDisclosure,
    };
    let (operation, _) = awaiting(backend).await;
    let profile = operation.profile_id;
    let recipient =
        sid_core::models::BindingScope::try_from(format!("org-{}", Uuid::now_v7().simple()))
            .unwrap();
    let ended = EndedBindingDisclosure {
        profile_id: profile,
        recipient: recipient.clone(),
        revision: 3,
        ended_at: Timestamp::from_microsecond(Timestamp::now().as_microsecond()).unwrap(),
    };
    let held = BindingDisclosure::Ended(ended.clone());
    let import = |disclosure: BindingDisclosure| async move {
        backend
            .import_binding_disclosure(&disclosure, test_audit())
            .await
    };
    assert!(import(held.clone()).await.unwrap());
    assert!(!import(held.clone()).await.unwrap(), "moved once");
    assert!(matches!(
        import(BindingDisclosure::Ended(EndedBindingDisclosure {
            revision: 4,
            ..ended
        }))
        .await,
        Err(Error::Conflict(_))
    ));

    assert_eq!(
        backend
            .binding_disclosure(profile, &recipient)
            .await
            .unwrap(),
        Some(held.clone())
    );
    assert_eq!(
        backend.binding_disclosures_of(profile).await.unwrap(),
        vec![held.clone()]
    );
    assert!(
        backend
            .approved_binding_disclosure(profile, &recipient)
            .await
            .unwrap()
            .is_none()
    );
    let former = BindingDisclosureDecisionId(Uuid::now_v7());
    assert!(
        !backend
            .keep_binding_disclosure_evidence(
                profile,
                &recipient,
                &DisclosureEvidence {
                    revision: 3,
                    decided_by: former,
                    expected: &[1; 40],
                    sealed: &[2; 40],
                },
                test_audit(),
            )
            .await
            .unwrap()
    );

    let at = |reviewed: u64, sealed: u8| BindingDisclosureReplacement {
        recipient: recipient.clone(),
        reviewed_revision: reviewed,
        source: vec![4, 5, 6],
        sealed: vec![sealed; 40],
        absent: Vec::new(),
    };
    let commit = |replacement: BindingDisclosureReplacement, by| async move {
        backend
            .commit_binding_disclosure(
                profile,
                &replacement,
                by,
                &[],
                Timestamp::now(),
                test_audit(),
            )
            .await
            .unwrap()
    };
    // Reviewed as if nothing was ever approved, and the former decision
    // repeated over the revision it had reviewed.
    let next = BindingDisclosureDecisionId(Uuid::now_v7());
    assert_eq!(commit(at(0, 1), next).await, DisclosureCommit::Stale);
    assert_eq!(commit(at(2, 1), former).await, DisclosureCommit::Stale);
    assert_eq!(
        backend
            .binding_disclosure(profile, &recipient)
            .await
            .unwrap(),
        Some(held)
    );
    assert_eq!(commit(at(3, 2), next).await, DisclosureCommit::Committed);
    // Its lost answer, asked for again.
    assert_eq!(commit(at(3, 2), next).await, DisclosureCommit::Replayed);
    let approved = backend
        .approved_binding_disclosure(profile, &recipient)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((approved.revision, approved.decided_by), (4, next));
    assert_eq!(approved.sealed, vec![2; 40]);
}

/// A decision fenced by the principal assignment its holder acts by commits
/// while that assignment stands and writes nothing once it moved on. Bug
/// prevented: a former holder's confirmation, delayed past the Profile's
/// hand-over, approving a disclosure for the next holder.
pub async fn test_a_disclosure_commits_only_under_its_holders_assignment(
    backend: &dyn StorageBackend,
) {
    use sid_core::models::binding_disclosure::{
        BindingDisclosureDecisionId, BindingDisclosureReplacement, DisclosureCommit,
    };
    use sid_core::models::{ActorFence, Principal, PrincipalAssignmentFence, PrincipalType};
    let (operation, _) = awaiting(backend).await;
    let profile = operation.profile_id;
    let recipient =
        sid_core::models::BindingScope::try_from(format!("org-{}", Uuid::now_v7().simple()))
            .unwrap();
    let address = format!("holder{}@sid.example.com", Uuid::now_v7().simple());
    backend
        .save_principal(&Principal::new_email(profile, &address), test_audit())
        .await
        .unwrap();
    let assignment = PrincipalAssignmentFence::of(
        &backend
            .get_principal_by_value(PrincipalType::Email, &address)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let commit = |reviewed: u64, assignment: PrincipalAssignmentFence| {
        let replacement = BindingDisclosureReplacement {
            recipient: recipient.clone(),
            reviewed_revision: reviewed,
            source: vec![4, 5, 6],
            sealed: vec![1; 40],
            absent: Vec::new(),
        };
        async move {
            backend
                .commit_binding_disclosure(
                    profile,
                    &replacement,
                    BindingDisclosureDecisionId(Uuid::now_v7()),
                    &[],
                    Timestamp::now(),
                    test_audit().fenced_by(ActorFence::Assignment(assignment)),
                )
                .await
        }
    };
    assert_eq!(
        commit(0, assignment).await.unwrap(),
        DisclosureCommit::Committed
    );
    let moved_on = PrincipalAssignmentFence {
        revision: assignment.revision + 1,
        ..assignment
    };
    assert!(matches!(commit(1, moved_on).await, Err(Error::Fenced(_))));
    assert_eq!(
        backend
            .binding_disclosure(profile, &recipient)
            .await
            .unwrap()
            .unwrap()
            .revision(),
        1
    );
}

/// An approval of the client alone commits only while the disclosure
/// revision it was shown over is in force, and leaves it as it is: over a
/// replaced revision, an ended approval or none it is
/// [`DecisionOutcome::Stale`] and nothing is written; of one racing a
/// replacement, either it commits first or it is stale. A denial reads no
/// disclosure. Bug prevented: a client admitted over details the holder
/// replaced between the review's last read and the commit.
pub async fn test_an_approval_of_the_client_stands_on_the_disclosure_shown(
    backend: &dyn StorageBackend,
) {
    use sid_core::models::BindingScope;
    use sid_core::models::binding_disclosure::{
        ApprovalDisclosure, BindingDisclosure, BindingDisclosureDecisionId,
        BindingDisclosureReplacement, DisclosureCommit, EndedBindingDisclosure,
    };
    let scope =
        || BindingScope::try_from(format!("org-{}", Uuid::now_v7().simple())).expect("a scope");
    let recipient = scope();
    let (first, session) = awaiting(backend).await;
    let profile = first.profile_id;
    let replace = |over: u64| {
        let replacement = BindingDisclosureReplacement {
            recipient: recipient.clone(),
            reviewed_revision: over,
            source: vec![1, 2, 3],
            sealed: vec![7; 40],
            absent: Vec::new(),
        };
        async move {
            backend
                .commit_binding_disclosure(
                    profile,
                    &replacement,
                    BindingDisclosureDecisionId(Uuid::now_v7()),
                    &[],
                    Timestamp::now(),
                    test_audit(),
                )
                .await
                .unwrap()
        }
    };
    let decide = |operation: &AuthorizationOperation,
                  session: &Session,
                  decision: AuthorizationDecision,
                  (recipient, revision): (BindingScope, u64)| {
        let (id, session) = (operation.id, session.id);
        async move {
            backend
                .decide_authorization_operation(
                    id,
                    session,
                    0,
                    &decision,
                    &reviewed(),
                    None,
                    Some(&ApprovalDisclosure::Unchanged {
                        recipient,
                        revision,
                    }),
                    Timestamp::now(),
                    test_audit(),
                )
                .await
                .unwrap()
        }
    };
    let held = || async {
        backend
            .binding_disclosure(profile, &recipient)
            .await
            .unwrap()
            .unwrap()
    };

    // None in force, then one replaced since it was shown: stale, and the
    // operation still awaits its decision.
    let shown = |revision| (recipient.clone(), revision);
    assert_eq!(
        decide(&first, &session, approve(), shown(1)).await,
        DecisionOutcome::Stale
    );
    assert_eq!(replace(0).await, DisclosureCommit::Committed);
    assert_eq!(replace(1).await, DisclosureCommit::Committed);
    assert_eq!(
        decide(&first, &session, approve(), shown(1)).await,
        DecisionOutcome::Stale
    );
    assert_eq!(
        backend
            .authorization_operation(first.id)
            .await
            .unwrap()
            .unwrap()
            .status,
        AuthorizationStatus::AwaitingConsent
    );
    assert!(
        backend
            .get_consent_by_client(profile, &first.client_id)
            .await
            .unwrap()
            .is_none(),
        "a stale approval admits no client"
    );

    // The revision in force: recorded, the disclosure untouched.
    let before = held().await;
    assert!(matches!(
        decide(&first, &session, approve(), shown(2)).await,
        DecisionOutcome::Recorded(_)
    ));
    assert_eq!(held().await, before);

    // A denial is recorded whatever became of the disclosure.
    let (denied, denied_session) = awaiting_for(backend, profile).await;
    assert!(matches!(
        decide(
            &denied,
            &denied_session,
            AuthorizationDecision::Deny,
            shown(1)
        )
        .await,
        DecisionOutcome::Recorded(_)
    ));

    // The same revision, no longer in force: its approval ended.
    let ended = scope();
    backend
        .import_binding_disclosure(
            &BindingDisclosure::Ended(EndedBindingDisclosure {
                profile_id: profile,
                recipient: ended.clone(),
                revision: 2,
                ended_at: Timestamp::from_microsecond(Timestamp::now().as_microsecond()).unwrap(),
            }),
            test_audit(),
        )
        .await
        .unwrap();
    let (over_ended, ended_session) = awaiting_for(backend, profile).await;
    assert_eq!(
        decide(&over_ended, &ended_session, approve(), (ended, 2)).await,
        DecisionOutcome::Stale
    );

    // Racing a replacement of the revision shown: the replacement commits
    // either way, the approval before it or not at all.
    let (racing, racing_session) = awaiting_for(backend, profile).await;
    let (decided, replaced) = tokio::join!(
        decide(&racing, &racing_session, approve(), shown(2)),
        replace(2)
    );
    assert_eq!(replaced, DisclosureCommit::Committed);
    assert!(
        matches!(
            decided,
            DecisionOutcome::Recorded(_) | DecisionOutcome::Stale
        ),
        "{decided:?}"
    );
    assert_eq!(held().await.revision(), 3);
}

/// An approval commits the relationship's approved disclosure with it, one
/// revision on, only over the revision its review read: a first approval
/// makes revision 1, a stale one (another approval landed since) is
/// [`DecisionOutcome::Stale`] and writes neither the disclosure nor the
/// decision, the next one over revision 1 makes revision 2, and a denial
/// changes nothing. The disclosure is the Profile's for that recipient,
/// whichever client's operation committed it. Bug prevented: a delayed
/// approval overwriting a newer disclosure, or a disclosure written apart
/// from the decision that authorized it.
pub async fn test_an_approval_commits_its_binding_disclosure(backend: &dyn StorageBackend) {
    use sid_core::models::binding_disclosure::{
        ApprovalDisclosure, ApprovedBindingDisclosure, BindingDisclosure,
        BindingDisclosureReplacement,
    };
    let replacement = |reviewed: u64, sealed: u8| BindingDisclosureReplacement {
        recipient: sid_core::models::BindingScope::try_from(format!(
            "org-{}",
            Uuid::now_v7().simple()
        ))
        .unwrap(),
        reviewed_revision: reviewed,
        source: vec![1, 2, 3],
        sealed: vec![sealed; 40],
        // Reviewed without a value, with the conditions it was asked under.
        absent: vec![ClaimRequest {
            subscription: sid_core::models::ClaimSubscription::Preferred,
            ..ClaimRequest::optional("middle_name", ClaimType::Data)
        }],
    };
    let first = replacement(0, 7);
    let recipient = first.recipient.clone();
    let at = |reviewed: u64, sealed: u8| BindingDisclosureReplacement {
        recipient: recipient.clone(),
        ..replacement(reviewed, sealed)
    };
    let (operation, session) = awaiting(backend).await;
    let profile = operation.profile_id;
    assert!(
        backend
            .approved_binding_disclosure(profile, &recipient)
            .await
            .unwrap()
            .is_none()
    );
    let decide = |operation: &AuthorizationOperation,
                  session: &Session,
                  decision: AuthorizationDecision,
                  replacement: Option<BindingDisclosureReplacement>| {
        let (id, session) = (operation.id, session.id);
        let disclosure = replacement.map(ApprovalDisclosure::Replaced);
        async move {
            backend
                .decide_authorization_operation(
                    id,
                    session,
                    0,
                    &decision,
                    &reviewed(),
                    None,
                    disclosure.as_ref(),
                    Timestamp::now(),
                    test_audit(),
                )
                .await
                .unwrap()
        }
    };

    assert!(matches!(
        decide(&operation, &session, approve(), Some(first)).await,
        DecisionOutcome::Recorded(_)
    ));
    let kept = backend
        .approved_binding_disclosure(profile, &recipient)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept.revision, 1);
    assert_eq!(kept.sealed, vec![7; 40]);
    assert_eq!(kept.source, vec![1, 2, 3]);
    assert_eq!(kept.decided_by, operation.id.into());
    assert_eq!(kept.absent.len(), 1);
    assert_eq!(kept.absent[0].claim_name, "middle_name");
    assert_eq!(
        kept.absent[0].subscription,
        sid_core::models::ClaimSubscription::Preferred,
        "the absent claim keeps its conditions"
    );

    // Another operation of the same Profile, reviewed over nothing: stale,
    // nothing written, the operation still awaiting.
    let (late, late_session) = awaiting_for(backend, profile).await;
    assert_eq!(
        decide(&late, &late_session, approve(), Some(at(0, 9))).await,
        DecisionOutcome::Stale
    );
    assert_eq!(
        backend
            .authorization_operation(late.id)
            .await
            .unwrap()
            .unwrap()
            .status,
        AuthorizationStatus::AwaitingConsent
    );
    assert_eq!(
        backend
            .approved_binding_disclosure(profile, &recipient)
            .await
            .unwrap()
            .unwrap()
            .sealed,
        vec![7; 40]
    );

    // Reviewed over revision 1: revision 2. A denial writes nothing.
    let (next, next_session) = awaiting_for(backend, profile).await;
    assert!(matches!(
        decide(&next, &next_session, approve(), Some(at(1, 8))).await,
        DecisionOutcome::Recorded(_)
    ));
    let (denied, denied_session) = awaiting_for(backend, profile).await;
    assert!(matches!(
        decide(
            &denied,
            &denied_session,
            AuthorizationDecision::Deny,
            Some(at(2, 6))
        )
        .await,
        DecisionOutcome::Recorded(_)
    ));
    let kept = backend
        .approved_binding_disclosure(profile, &recipient)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((kept.revision, kept.sealed.clone()), (2, vec![8; 40]));
    assert_eq!(kept.decided_by, next.id.into());
    assert_eq!(
        backend.binding_disclosures_of(profile).await.unwrap(),
        vec![BindingDisclosure::Approved(kept.clone())]
    );

    // Moved to another Profile's installation: held as moved, a repeat
    // writes nothing, another one for the same pair is a conflict.
    let (moved_to, _) = awaiting(backend).await;
    let moved = ApprovedBindingDisclosure {
        profile_id: moved_to.profile_id,
        updated_at: Timestamp::from_microsecond(Timestamp::now().as_microsecond()).unwrap(),
        ..kept.clone()
    };
    let held = BindingDisclosure::Approved(moved.clone());
    assert!(
        backend
            .import_binding_disclosure(&held, test_audit())
            .await
            .unwrap()
    );
    assert!(
        !backend
            .import_binding_disclosure(&held, test_audit())
            .await
            .unwrap()
    );
    let other = BindingDisclosure::Approved(ApprovedBindingDisclosure {
        sealed: vec![1; 40],
        ..moved.clone()
    });
    assert!(matches!(
        backend
            .import_binding_disclosure(&other, test_audit())
            .await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        backend
            .approved_binding_disclosure(moved.profile_id, &recipient)
            .await
            .unwrap(),
        Some(moved)
    );
}

/// A consent revoked and then approved again holds only what the new
/// approval grants, as stored: a scope and a claim revoked with it are not
/// restored by approving a narrower request.
pub async fn test_reapproval_after_revocation_grants_only_the_approval(
    backend: &dyn StorageBackend,
) {
    let (operation, session) = awaiting(backend).await;
    let mut revoked = ConsentRecord::new(operation.profile_id, operation.client_id.clone());
    revoked.grant_scopes(
        operation.resource_id,
        &["openid".into(), "read".into(), "write".into()],
    );
    revoked.grant_claim("name", ClaimType::Data, ConsentMode::Static);
    revoked.as_requested().unwrap().grant();
    revoked.as_active().unwrap().revoke_all();
    backend
        .create_consent(&revoked, test_audit())
        .await
        .unwrap();
    // The review was built on the revoked consent as stored.
    let held = backend
        .get_consent_by_client(operation.profile_id, &operation.client_id)
        .await
        .unwrap();

    let recorded = backend
        .decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &approve(),
            &reviewed(),
            held.as_ref(),
            None,
            Timestamp::now(),
            test_audit(),
        )
        .await
        .unwrap();
    assert!(
        matches!(recorded, DecisionOutcome::Recorded(_)),
        "{recorded:?}"
    );
    let consent = backend
        .get_consent_by_client(operation.profile_id, &operation.client_id)
        .await
        .unwrap()
        .expect("the approval's consent");
    assert_eq!(consent.id, revoked.id);
    assert_eq!(consent.status, ConsentStatus::Active);
    assert!(consent.covers(operation.resource_id, &operation.scopes, &[]));
    assert!(!consent.covers(operation.resource_id, &["write".into()], &[]));
    let name = ClaimRequest::required("name", ClaimType::Data);
    assert!(!consent.covers(operation.resource_id, &[], &[&name]));
    assert!(
        consent
            .grants
            .iter()
            .filter(|g| g.is_active())
            .all(|g| g.claim_name == "email")
    );
}

/// A denial grants nothing: no consent appears for the pair.
pub async fn test_denial_grants_nothing(backend: &dyn StorageBackend) {
    let (operation, session) = awaiting(backend).await;
    let outcome = backend
        .decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &AuthorizationDecision::Deny,
            &[],
            None,
            None,
            Timestamp::now(),
            test_audit(),
        )
        .await
        .unwrap();
    assert!(
        matches!(outcome, DecisionOutcome::Recorded(ref op) if op.status == AuthorizationStatus::Denied),
        "{outcome:?}"
    );
    assert!(
        backend
            .get_consent_by_client(operation.profile_id, &operation.client_id)
            .await
            .unwrap()
            .is_none()
    );
}

/// Disable the operation's client, as an administrator's update does.
async fn disable_client(backend: &dyn StorageBackend, operation: &AuthorizationOperation) {
    let mut client = backend
        .get_oauth2_client(&operation.client_id)
        .await
        .unwrap()
        .unwrap();
    client.active = false;
    assert!(
        backend
            .update_oauth2_client(&client, test_audit())
            .await
            .unwrap()
    );
}

/// An approval for a client disabled after the review grants nothing: the
/// commit reads the client again, so no reusable consent is stored that a
/// later refusal at code issuance would leave behind, and the operation still
/// awaits a decision. A denial grants nothing and is still recorded, and an
/// approval recorded before the client was disabled is still its replay.
/// Bug prevented: the approval stored a new consent for a disabled client.
pub async fn test_approval_for_a_disabled_client_grants_nothing(backend: &dyn StorageBackend) {
    let (operation, session) = awaiting(backend).await;
    disable_client(backend, &operation).await;
    assert_eq!(
        backend
            .decide_authorization_operation(
                operation.id,
                session.id,
                0,
                &approve(),
                &reviewed(),
                None,
                None,
                Timestamp::now(),
                test_audit(),
            )
            .await
            .unwrap(),
        DecisionOutcome::NotFound
    );
    assert!(
        backend
            .get_consent_by_client(operation.profile_id, &operation.client_id)
            .await
            .unwrap()
            .is_none(),
        "a consent was stored for a disabled client"
    );
    let stored = backend
        .authorization_operation(operation.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, AuthorizationStatus::AwaitingConsent);
    let denied = backend
        .decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &AuthorizationDecision::Deny,
            &[],
            None,
            None,
            Timestamp::now(),
            test_audit(),
        )
        .await
        .unwrap();
    assert!(
        matches!(denied, DecisionOutcome::Recorded(ref op) if op.status == AuthorizationStatus::Denied),
        "{denied:?}"
    );

    let (operation, session) = awaiting(backend).await;
    let now = Timestamp::now();
    let recorded = backend
        .decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &approve(),
            &reviewed(),
            None,
            None,
            now,
            test_audit(),
        )
        .await
        .unwrap();
    assert!(
        matches!(recorded, DecisionOutcome::Recorded(_)),
        "{recorded:?}"
    );
    disable_client(backend, &operation).await;
    assert!(matches!(
        backend
            .decide_authorization_operation(
                operation.id,
                session.id,
                0,
                &approve(),
                &reviewed(),
                None,
                None,
                now,
                test_audit(),
            )
            .await
            .unwrap(),
        DecisionOutcome::Replayed(_)
    ));
}

/// An existing consent of the operation's Profile to its client, granting
/// the operation's scopes and an active email claim, as stored.
async fn existing_consent(
    backend: &dyn StorageBackend,
    operation: &AuthorizationOperation,
) -> ConsentRecord {
    let mut consent = ConsentRecord::new(operation.profile_id, operation.client_id.clone());
    consent.grant_scopes(operation.resource_id, &operation.scopes);
    consent.grant_claim("email", ClaimType::Data, ConsentMode::Static);
    consent.as_requested().unwrap().grant();
    backend
        .create_consent(&consent, test_audit())
        .await
        .unwrap();
    backend
        .get_consent_by_client(operation.profile_id, &operation.client_id)
        .await
        .unwrap()
        .expect("the stored consent")
}

/// A delayed approval never undoes a disconnect committed after its review:
/// the review was built on the holder's consent, the holder disconnected the
/// site, which supersedes the request still awaiting a decision, and the
/// approval reaching the store afterwards writes nothing, so no consent
/// reappears. A new request after the disconnect, built on no consent, may
/// be approved afresh. Bug prevented: the approval recreated the deleted
/// consent and granted it anew.
pub async fn test_delayed_approval_after_a_disconnect_is_stale(backend: &dyn StorageBackend) {
    let (operation, session) = awaiting(backend).await;
    let held = existing_consent(backend, &operation).await;
    assert!(backend.delete_consent(held.id, test_audit()).await.unwrap());
    assert_eq!(
        backend
            .decide_authorization_operation(
                operation.id,
                session.id,
                0,
                &approve(),
                &reviewed(),
                Some(&held),
                None,
                Timestamp::now(),
                test_audit(),
            )
            .await
            .unwrap(),
        DecisionOutcome::NotFound
    );
    assert!(
        backend
            .get_consent_by_client(operation.profile_id, &operation.client_id)
            .await
            .unwrap()
            .is_none(),
        "the disconnected consent reappeared"
    );
    let stored = backend
        .authorization_operation(operation.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, AuthorizationStatus::Expired);

    let fresh_request = beside(backend, &operation).await;
    let fresh = backend
        .decide_authorization_operation(
            fresh_request.id,
            session.id,
            0,
            &approve(),
            &reviewed(),
            None,
            None,
            Timestamp::now(),
            test_audit(),
        )
        .await
        .unwrap();
    assert!(matches!(fresh, DecisionOutcome::Recorded(_)), "{fresh:?}");
    assert!(
        backend
            .get_consent_by_client(operation.profile_id, &operation.client_id)
            .await
            .unwrap()
            .is_some()
    );
}

/// A delayed approval never undoes a claim revocation committed after its
/// review: the holder revoked the email disclosure, and the approval built
/// on the earlier consent is stale and leaves the revocation in force.
pub async fn test_delayed_approval_after_a_claim_revocation_is_stale(backend: &dyn StorageBackend) {
    let (operation, session) = awaiting(backend).await;
    let held = existing_consent(backend, &operation).await;
    backend
        .change_claim_grant(
            held.id,
            "email",
            sid_core::models::consent::ClaimDecision::Revoke,
            test_audit(),
        )
        .await
        .unwrap();
    let revoked = backend
        .get_consent_by_client(operation.profile_id, &operation.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        backend
            .decide_authorization_operation(
                operation.id,
                session.id,
                0,
                &approve(),
                &reviewed(),
                Some(&held),
                None,
                Timestamp::now(),
                test_audit(),
            )
            .await
            .unwrap(),
        DecisionOutcome::Stale
    );
    let after = backend
        .get_consent_by_client(operation.profile_id, &operation.client_id)
        .await
        .unwrap()
        .unwrap();
    assert!(after.same_state(&revoked), "the revocation was undone");
}

/// Another stored operation of the same Profile, session and client as
/// `operation`, awaiting consent: an independent request reviewed beside it.
async fn beside(
    backend: &dyn StorageBackend,
    operation: &AuthorizationOperation,
) -> AuthorizationOperation {
    let other = AuthorizationOperation {
        id: AuthorizationOperationId::generate(),
        ..operation.clone()
    };
    backend
        .create_authorization_operation(&other, test_audit())
        .await
        .unwrap();
    other
}

/// A delayed approval never restores access the holder ended, even when the
/// consent it was reviewed over (none) reads the same again: two requests are
/// reviewed before any consent, the second is approved and creates one, the
/// holder disconnects, and the first approval arriving afterwards records
/// nothing. The disconnect supersedes the requests still awaiting a decision,
/// so absence before and after it is never taken for the same state. The
/// decided second request keeps its outcome, and a new request after the
/// disconnect can be approved afresh. Bug prevented: the late approval
/// recreated the consent the holder had just disconnected.
pub async fn test_delayed_approval_after_a_grant_and_disconnect_is_refused(
    backend: &dyn StorageBackend,
) {
    let (first, session) = awaiting(backend).await;
    let second = beside(backend, &first).await;
    let now = Timestamp::now();
    let granted = backend
        .decide_authorization_operation(
            second.id,
            session.id,
            0,
            &approve(),
            &reviewed(),
            None,
            None,
            now,
            test_audit(),
        )
        .await
        .unwrap();
    assert!(
        matches!(granted, DecisionOutcome::Recorded(_)),
        "{granted:?}"
    );
    let consent = backend
        .get_consent_by_client(first.profile_id, &first.client_id)
        .await
        .unwrap()
        .expect("the second request's consent");
    assert!(
        backend
            .delete_consent(consent.id, test_audit())
            .await
            .unwrap()
    );

    let late = backend
        .decide_authorization_operation(
            first.id,
            session.id,
            0,
            &approve(),
            &reviewed(),
            None,
            None,
            Timestamp::now(),
            test_audit(),
        )
        .await
        .unwrap();
    assert_eq!(late, DecisionOutcome::NotFound);
    assert!(
        backend
            .get_consent_by_client(first.profile_id, &first.client_id)
            .await
            .unwrap()
            .is_none(),
        "the disconnected consent reappeared"
    );
    let decided = backend
        .authorization_operation(second.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decided.status, AuthorizationStatus::Approved);

    let fresh = beside(backend, &first).await;
    let again = backend
        .decide_authorization_operation(
            fresh.id,
            session.id,
            0,
            &approve(),
            &reviewed(),
            None,
            None,
            Timestamp::now(),
            test_audit(),
        )
        .await
        .unwrap();
    assert!(matches!(again, DecisionOutcome::Recorded(_)), "{again:?}");
}

/// Another session, or an expired operation, takes no decision.
pub async fn test_decision_needs_its_session_and_lifetime(backend: &dyn StorageBackend) {
    let (operation, session) = awaiting(backend).await;
    for (by, at) in [
        (SessionId::generate(), Timestamp::now()),
        (session.id, operation.expires_at),
    ] {
        assert_eq!(
            backend
                .decide_authorization_operation(
                    operation.id,
                    by,
                    0,
                    &approve(),
                    &reviewed(),
                    None,
                    None,
                    at,
                    test_audit()
                )
                .await
                .unwrap(),
            DecisionOutcome::NotFound
        );
    }
    assert_eq!(
        backend
            .decide_authorization_operation(
                AuthorizationOperationId::generate(),
                session.id,
                0,
                &approve(),
                &reviewed(),
                None,
                None,
                Timestamp::now(),
                test_audit()
            )
            .await
            .unwrap(),
        DecisionOutcome::NotFound
    );
    let stored = backend
        .authorization_operation(operation.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, AuthorizationStatus::AwaitingConsent);
}

/// Concurrent decisions on one revision record exactly one; the other sees
/// it as its own replay when it asked the same, else a conflict.
pub async fn test_concurrent_decisions_record_one(backend: &dyn StorageBackend) {
    let (operation, session) = awaiting(backend).await;
    let now = Timestamp::now();
    let approval = approve();
    let shown = reviewed();
    let (a, b) = tokio::join!(
        backend.decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &approval,
            &shown,
            None,
            None,
            now,
            test_audit()
        ),
        backend.decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &AuthorizationDecision::Deny,
            &[],
            None,
            None,
            now,
            test_audit()
        ),
    );
    let outcomes = [a.unwrap(), b.unwrap()];
    let recorded = outcomes
        .iter()
        .filter(|o| matches!(o, DecisionOutcome::Recorded(_)))
        .count();
    assert_eq!(recorded, 1, "{outcomes:?}");
    assert!(
        outcomes
            .iter()
            .any(|o| matches!(o, DecisionOutcome::Conflict)),
        "{outcomes:?}"
    );

    let (operation, session) = awaiting(backend).await;
    let (a, b) = tokio::join!(
        backend.decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &approval,
            &shown,
            None,
            None,
            now,
            test_audit()
        ),
        backend.decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &approval,
            &shown,
            None,
            None,
            now,
            test_audit()
        ),
    );
    let mut outcomes = [a.unwrap(), b.unwrap()];
    outcomes.sort_by_key(|o| matches!(o, DecisionOutcome::Replayed(_)));
    assert!(
        matches!(
            outcomes,
            [DecisionOutcome::Recorded(_), DecisionOutcome::Replayed(_)]
        ),
        "{outcomes:?}"
    );
    let consent = backend
        .get_consent_by_client(operation.profile_id, &operation.client_id)
        .await
        .unwrap()
        .unwrap();
    // One decision recorded: the shared email and the refused phone, once.
    assert_eq!(consent.grants.len(), 2);
    assert_eq!(consent.grants.iter().filter(|g| g.is_active()).count(), 1);
}

/// The issuer completes an approval once, storing its code in the same
/// commit; a second completion, also a concurrent one, stores nothing.
pub async fn test_completion_issues_one_code(backend: &dyn StorageBackend) {
    let (operation, session) = awaiting(backend).await;
    let now = Timestamp::now();
    assert_eq!(
        backend
            .complete_authorization_operation(
                operation.id,
                Some(&code(&operation, &session)),
                now,
                test_audit()
            )
            .await
            .unwrap(),
        CompletionOutcome::NotDecided,
        "an undecided operation completed"
    );
    backend
        .decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &approve(),
            &reviewed(),
            None,
            None,
            now,
            test_audit(),
        )
        .await
        .unwrap();

    let (first, second) = (code(&operation, &session), code(&operation, &session));
    let (a, b) = tokio::join!(
        backend.complete_authorization_operation(operation.id, Some(&first), now, test_audit()),
        backend.complete_authorization_operation(operation.id, Some(&second), now, test_audit()),
    );
    let outcomes = [a.unwrap(), b.unwrap()];
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == CompletionOutcome::Completed)
            .count(),
        1,
        "{outcomes:?}"
    );
    let stored = [
        backend
            .get_auth_code_by_hash(&first.code_hash)
            .await
            .unwrap(),
        backend
            .get_auth_code_by_hash(&second.code_hash)
            .await
            .unwrap(),
    ];
    assert_eq!(
        stored.iter().filter(|c| c.is_some()).count(),
        1,
        "not exactly one code stored"
    );
    let completed = backend
        .authorization_operation(operation.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(completed.status, AuthorizationStatus::Completed);
    // A decision repeated after completion still reads as its own replay.
    assert!(matches!(
        backend
            .decide_authorization_operation(
                operation.id,
                session.id,
                0,
                &approve(),
                &reviewed(),
                None,
                None,
                now,
                test_audit()
            )
            .await
            .unwrap(),
        DecisionOutcome::Replayed(_)
    ));
}

/// A denial completes with no code; an expired decision does not complete.
pub async fn test_denial_and_expiry_at_completion(backend: &dyn StorageBackend) {
    let (operation, session) = awaiting(backend).await;
    let now = Timestamp::now();
    backend
        .decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &AuthorizationDecision::Deny,
            &[],
            None,
            None,
            now,
            test_audit(),
        )
        .await
        .unwrap();
    assert_eq!(
        backend
            .complete_authorization_operation(operation.id, None, now, test_audit())
            .await
            .unwrap(),
        CompletionOutcome::Completed
    );

    let (operation, session) = awaiting(backend).await;
    backend
        .decide_authorization_operation(
            operation.id,
            session.id,
            0,
            &approve(),
            &reviewed(),
            None,
            None,
            now,
            test_audit(),
        )
        .await
        .unwrap();
    let late = code(&operation, &session);
    assert_eq!(
        backend
            .complete_authorization_operation(
                operation.id,
                Some(&late),
                operation.expires_at,
                test_audit()
            )
            .await
            .unwrap(),
        CompletionOutcome::NotDecided
    );
    assert!(
        backend
            .get_auth_code_by_hash(&late.code_hash)
            .await
            .unwrap()
            .is_none()
    );
}
