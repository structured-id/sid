// SPDX-License-Identifier: AGPL-3.0-only
//! The organization's own use of an application on the real stores: one
//! scenario, from the authorization to UserInfo over HTTP, on SQLite and on
//! PostgreSQL. What the sign-in recorded has to survive the code, the session
//! and its refresh in that store for the later reads to answer right.

#![cfg(feature = "http")]

use crate::common;
use crate::served_issuer::{CLIENT, ServedIssuer, serve, tokens};

use std::sync::Arc;

use serde_json::Value;
use sid_core::models::admitted_disclosure::{
    AdmittedDisclosure, AdmittedValue, AdmittedVerification, FieldEvidence, KeptClaim, UseDecision,
};
use sid_core::models::{
    AuditEntry, ClaimRequest, ClaimType, EmailLabel, Origin, Profile, ProfileEmail, ProfileEmailId,
};
use sid_plugin::StorageBackend;
use sid_plugin::history_keys::HistoryKeyStore;
use sid_storage::sqlite::SqliteBackend;

const FIELDS: &str = "openid profile email";

#[tokio::test]
async fn own_use_on_sqlite() {
    for scenario in [Source::Local, Source::Outside] {
        let dir = tempfile::tempdir().expect("data directory");
        let sqlite = SqliteBackend::new(dir.path().join("sid.db").to_str().expect("UTF-8 path"))
            .await
            .expect("SQLite store");
        let keys = Arc::new(sqlite.history_keys());
        scenario.run(Arc::new(sqlite), keys).await;
    }
}

#[tokio::test]
async fn own_use_on_postgres() {
    for scenario in [Source::Local, Source::Outside] {
        sid_storage::testing::in_isolated_postgres(move |storage| async move {
            let keys = Arc::new(sid_storage::PgHistoryKeyStore::new(storage.pool().clone()));
            scenario.run(Arc::new(storage), keys).await;
        })
        .await;
    }
}

/// Whose identity signs in to the application.
#[derive(Clone, Copy)]
enum Source {
    /// The installation's own user.
    Local,
    /// A user another authority holds, admitted here.
    Outside,
}

impl Source {
    async fn run(self, storage: Arc<dyn StorageBackend>, keys: Arc<dyn HistoryKeyStore>) {
        match self {
            Self::Local => a_local_user(storage, keys).await,
            Self::Outside => an_outside_user(storage, keys).await,
        }
    }
}

/// The installation's own user signs in with no decision to make, the
/// application reads the current fields in the form it asked, through a
/// refresh and after an edit, and a withdrawn statement ends all of it.
async fn a_local_user(storage: Arc<dyn StorageBackend>, keys: Arc<dyn HistoryKeyStore>) {
    let mut client = common::test_client();
    client.claim_requests = vec![ClaimRequest::optional("email", ClaimType::Attestation)];
    let mut profile = Profile::new(Some("alice"));
    profile.given_name = Some("Alice".into());
    storage
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    let served = serve(storage, keys, client, profile).await;
    email(&served, "alice@sid.example.com", true).await;

    // Until an administrator states it, the user decides.
    asks_for_consent(&served).await;
    operate(&served, true).await;

    let issued = served.grant(FIELDS).await;
    let info = info(&served, &issued.access).await;
    assert_eq!(info["given_name"], "Alice", "{info}");
    assert_eq!(info["email_verified"], true, "{info}");
    assert!(info.get("email").is_none(), "only its confirmation: {info}");
    assert!(consent(&served).await.is_none(), "no consent is made up");

    let mut renamed = served
        .storage
        .get_profile(served.profile.id)
        .await
        .unwrap()
        .unwrap();
    renamed.given_name = Some("Alicia".into());
    assert!(
        served
            .storage
            .update_profile(&renamed, AuditEntry::system("test", "rename").into())
            .await
            .unwrap()
    );
    email(&served, "alicia@sid.example.com", false).await;
    let refreshed = tokens(served.refresh(&issued.refresh).await).await;
    for access in [&issued.access, &refreshed.access] {
        let info = self::info(&served, access).await;
        assert_eq!(info["given_name"], "Alicia", "{info}");
        assert_eq!(info["email_verified"], false, "{info}");
        assert!(info.get("email").is_none(), "{info}");
    }

    ends_with_control(&served, &refreshed.access, &refreshed.refresh).await;
}

/// A user another authority holds: the application gets what the entry for
/// this use answered, in that form, and a newer entry replaces it.
async fn an_outside_user(storage: Arc<dyn StorageBackend>, keys: Arc<dyn HistoryKeyStore>) {
    let mut client = common::test_client();
    client.claim_requests = vec![
        ClaimRequest::optional("email", ClaimType::Attestation),
        ClaimRequest::optional("given_name", ClaimType::Data),
    ];
    let subject = uuid::Uuid::now_v7();
    // The record an admitted entry creates.
    let admitted = sid::federated_record::record_of(
        storage.as_ref(),
        "https://central.sid.example.com/i/c",
        subject,
        Origin::Personal,
        sid::federated_record::Creation::Authorized,
        AuditEntry::system("test", "entry").into(),
    )
    .await
    .expect("the entry's record");
    let served = serve(storage, keys, client, admitted.profile).await;
    operate(&served, true).await;

    keep(
        &served,
        1,
        "Olena",
        &[("email", true), ("given_name", false)],
    )
    .await;
    let issued = served.grant(FIELDS).await;
    let info = info(&served, &issued.access).await;
    assert_eq!(info["given_name"], "Olena", "{info}");
    assert_eq!(info["email_verified"], true, "{info}");
    assert!(info.get("email").is_none(), "only its confirmation: {info}");
    assert_eq!(info["sub"], subject.to_string(), "its Binding");

    keep(&served, 2, "Olha", &[("email", true)]).await;
    let refreshed = tokens(served.refresh(&issued.refresh).await).await;
    let info = self::info(&served, &refreshed.access).await;
    assert!(info.get("given_name").is_none(), "not answered now: {info}");
    assert_eq!(info["email_verified"], true, "{info}");

    ends_with_control(&served, &refreshed.access, &refreshed.refresh).await;
}

/// Withdrawing the statement ends what rested on it: an unredeemed code, the
/// refresh and every field; a new sign-in asks the user.
async fn ends_with_control(served: &ServedIssuer, access: &str, refresh: &str) {
    let unused = served.code(FIELDS).await;
    operate(served, false).await;
    for refused in [served.redeem(&unused).await, served.refresh(refresh).await] {
        assert_eq!(refused.status(), 400);
        let body: Value = refused.json().await.unwrap();
        assert_eq!(body["error"], "invalid_grant", "{body}");
    }
    let info = info(served, access).await;
    let fields: Vec<_> = info.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["sub"], "identity alone");
    asks_for_consent(served).await;
}

async fn asks_for_consent(served: &ServedIssuer) {
    let refused = served
        .authorize(FIELDS)
        .await
        .expect_err("a decision is owed");
    assert_eq!(
        common::error_reason(&refused),
        Some("CONSENT_REQUIRED".to_owned()),
        "{refused:?}"
    );
}

/// State whether the organization operates the application.
async fn operate(served: &ServedIssuer, operated: bool) {
    let storage = &served.storage;
    let client = storage.get_oauth2_client(CLIENT).await.unwrap().unwrap();
    let mut app = storage
        .get_application(client.application_id)
        .await
        .unwrap()
        .unwrap();
    app.operated_by_organization = operated;
    assert!(
        storage
            .update_application(&app, AuditEntry::system("test", "operate").into())
            .await
            .unwrap()
    );
}

async fn info(served: &ServedIssuer, access: &str) -> Value {
    let answered = served.user_info(access).await;
    assert_eq!(answered.status(), 200);
    answered.json().await.unwrap()
}

async fn consent(served: &ServedIssuer) -> Option<sid_core::models::ConsentRecord> {
    served
        .storage
        .get_consent_by_client(served.profile.id, CLIENT)
        .await
        .unwrap()
}

/// Make `address` the user's primary email.
async fn email(served: &ServedIssuer, address: &str, verified: bool) {
    let now = jiff::Timestamp::now();
    served
        .storage
        .create_profile_email(
            &ProfileEmail {
                id: ProfileEmailId::new(),
                profile_id: served.profile.id,
                email: address.into(),
                label: EmailLabel::Personal,
                custom_label: None,
                is_primary: true,
                verified,
                verified_at: verified.then_some(now),
                code_confirmed_at: None,
                created_at: now,
                updated_at: now,
            },
            AuditEntry::system("test", "email").into(),
        )
        .await
        .unwrap();
}

/// Keep what the user's entries proved, their name and verified email, with
/// `answered` what the entry for this application's UserInfo use brought:
/// each field and whether as a confirmation alone.
async fn keep(served: &ServedIssuer, revision: u64, given_name: &str, answered: &[(&str, bool)]) {
    let value = |name: &str, value: &str| AdmittedValue {
        schema_version: "v1".into(),
        name: name.into(),
        value: Some(value.into()),
        verification: Some(AdmittedVerification {
            method: "email_code".into(),
            assurance_level: "basic".into(),
            verified_at: 1_771_063_200,
            valid_until: None,
        }),
        evidence: FieldEvidence::default(),
    };
    let held = served
        .storage
        .admitted_disclosure(served.profile.id)
        .await
        .unwrap();
    let next = AdmittedDisclosure {
        local_reference: served.profile.id,
        revision,
        complete: false,
        root: [revision as u8; 32],
        assurance: 1,
        values: vec![
            value("email", "outside@partner.example"),
            value("given_name", given_name),
        ],
        decisions: vec![UseDecision {
            scope: sid::federated_admission::use_scope(
                CLIENT,
                Some(&served.userinfo.id.to_string()),
            ),
            whole_for: None,
            answered: answered
                .iter()
                .map(|(name, attestation)| KeptClaim {
                    name: (*name).into(),
                    attestation: *attestation,
                    requires_verification: false,
                })
                .collect(),
            declined: vec![],
        }],
        source: None,
    };
    assert!(
        served
            .storage
            .set_admitted_disclosure(
                &next,
                held.as_ref(),
                AuditEntry::system("test", "entry").into(),
            )
            .await
            .unwrap()
    );
}
