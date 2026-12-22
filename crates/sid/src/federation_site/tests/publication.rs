// SPDX-License-Identifier: AGPL-3.0-only
//! Delivery of the site's statements to the platform: owed with the change
//! that makes the held statements stale, made from the settings and the
//! certificate as they stand when the work runs.

use std::sync::Mutex;

use sid_core::models::{ClaimedWork, Origin, WorkId};
use sid_proto::sid::v1::admin::UpdateLoginSettingsRequest;

use super::*;
use crate::login_settings::LoginSettingsAdmin;
use crate::test_support::operation;

/// The platform: records what it is handed, answering `answer`.
struct Platform {
    published: Mutex<Vec<Vec<u8>>>,
    answer: fn() -> Result<Published, PublishError>,
}

impl Platform {
    fn answering(answer: fn() -> Result<Published, PublishError>) -> Arc<Self> {
        Arc::new(Self {
            published: Mutex::new(Vec::new()),
            answer,
        })
    }
}

#[async_trait::async_trait]
impl AdmissionPublisher for Platform {
    async fn publish(&self, statement: &[u8]) -> Result<Published, PublishError> {
        self.published.lock().unwrap().push(statement.to_vec());
        (self.answer)()
    }
}

/// The publication work owed now, claimed.
async fn owed(storage: &dyn StorageBackend) -> Vec<ClaimedWork> {
    storage
        .claim_work(
            &[WorkKind::new(SITE_ADMISSION_PUBLICATION_KIND).unwrap()],
            "test",
            100,
            Duration::from_secs(60),
        )
        .await
        .unwrap()
}

/// A claimed attempt the handler runs; it reads nothing from it.
fn attempt() -> ClaimedWork {
    ClaimedWork {
        id: WorkId::new(),
        kind: WorkKind::new(SITE_ADMISSION_PUBLICATION_KIND).unwrap(),
        payload: Vec::new(),
        attempt: 1,
        max_attempts: 5,
        generation: 1,
        expires_at: None,
        created_at: jiff::Timestamp::now(),
        due_at: jiff::Timestamp::now(),
    }
}

/// The handler of `i`'s site over `platform`.
fn handler(i: &Installed, platform: Option<Arc<Platform>>) -> AdmissionPublications {
    AdmissionPublications::new(
        Arc::new(FederationSite::new(
            i.storage.clone(),
            crate::test_support::keys(),
            i.recipient.clone(),
            i.organization,
        )),
        platform.map(|p| p as Arc<dyn AdmissionPublisher>),
    )
}

// Holding a certificate and every change of the login settings owe one
// publication each, committed with the change; a command that changes
// nothing owes none, and holding the same certificate again owes nothing
// new. Bug prevented: a settings change the platform never learns of (a
// closed switch or a removed source organization still offered there), or
// a delivery lost because it was not stored with the change.
#[tokio::test]
async fn changes_owe_their_publication() {
    let i = installed().await;
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site
        .hold(&i.admin, certificate.clone(), vec![])
        .await
        .unwrap();
    i.site.hold(&i.admin, certificate, vec![]).await.unwrap();
    assert_eq!(owed(i.storage.as_ref()).await.len(), 1, "the hold");

    let settings = LoginSettingsAdmin::new(i.storage.clone());
    let open = |revision: u64| UpdateLoginSettingsRequest {
        allow_personal_profiles: Some(true),
        expected_revision: revision,
        ..Default::default()
    };
    let read = settings.settings(&i.admin).await.unwrap();
    let opened = settings
        .update(
            &i.admin,
            operation(i.storage.as_ref(), "open").await,
            open(read.revision),
        )
        .await
        .unwrap();
    assert_eq!(owed(i.storage.as_ref()).await.len(), 1, "the change");
    settings
        .update(
            &i.admin,
            operation(i.storage.as_ref(), "again").await,
            open(opened.revision),
        )
        .await
        .unwrap();
    assert!(
        owed(i.storage.as_ref()).await.is_empty(),
        "a command changing nothing"
    );
}

// The work hands the platform the statement of every entry the certificate
// lists, made from the settings stored when it runs: a later change is in
// it even though an earlier one owed the work. A newer revision already
// standing there ends the work; a platform that is away retries it; a
// statement the platform refuses fails it. Bug prevented: a delivery of
// stale conditions, a superseded statement retried for two weeks, or an
// outage read as a final refusal that drops the delivery.
#[tokio::test]
async fn the_work_delivers_the_current_statements() {
    let i = installed().await;
    let platform = Platform::answering(|| Ok(Published::Held));
    // Not enrolled: nothing to state and nobody asked.
    assert!(matches!(
        handler(&i, Some(platform.clone())).handle(&attempt()).await,
        WorkOutcome::Done(_)
    ));
    assert!(platform.published.lock().unwrap().is_empty());

    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site.hold(&i.admin, certificate, vec![]).await.unwrap();
    let settings = LoginSettings {
        allow_personal_profiles: true,
        revision: 3,
        ..LoginSettings::default()
    };
    assert!(
        i.storage
            .set_login_settings(
                &settings,
                None,
                AuditEntry::system("test", "settings").into()
            )
            .await
            .unwrap()
    );
    assert!(matches!(
        handler(&i, Some(platform.clone())).handle(&attempt()).await,
        WorkOutcome::Done(_)
    ));
    let published = platform.published.lock().unwrap().clone();
    assert_eq!(published.len(), 1, "one entry, one statement");
    let stated = i
        .recipient
        .accept_admission(&published[0], &StatusPolicy::default(), SystemTime::now())
        .await
        .unwrap()
        .admission;
    assert_eq!(stated.revision, 3);
    assert!(stated.allow_personal_profiles);
    assert_eq!(stated.mount, Mount::parse(&i.mount).unwrap());

    let away = Platform::answering(|| Err(PublishError::Unavailable("away".into())));
    assert!(matches!(
        handler(&i, Some(away)).handle(&attempt()).await,
        WorkOutcome::Retry(_)
    ));
    let refused = Platform::answering(|| Err(PublishError::Refused("forged".into())));
    assert!(matches!(
        handler(&i, Some(refused)).handle(&attempt()).await,
        WorkOutcome::Permanent(_)
    ));
    // A build that names no platform has nobody to tell.
    assert!(matches!(
        handler(&i, None).handle(&attempt()).await,
        WorkOutcome::Done(_)
    ));
}

// A newer revision, or other conditions at this revision, standing at the
// platform end the work without a retry or a revision chosen here: the
// settings stay in force and keep admitting, wait for the administrator's
// comparison, and are stated nothing more of meanwhile. Bug prevented: a
// superseded or conflicting statement retried for two weeks, a site
// bumping its own revision past the platform's record, or a refused
// publication closing an open entry.
#[tokio::test]
async fn settings_the_platform_did_not_take_wait_for_comparison() {
    let answers: [(Published, fn() -> Result<Published, PublishError>); 2] = [
        (Published::Superseded, || Ok(Published::Superseded)),
        (Published::RevisionConflict, || {
            Ok(Published::RevisionConflict)
        }),
    ];
    for (answer, answering) in answers {
        let i = installed().await;
        let certificate = i
            .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
            .await;
        i.site.hold(&i.admin, certificate, vec![]).await.unwrap();
        let settings = LoginSettings {
            allow_personal_profiles: true,
            revision: 3,
            ..LoginSettings::default()
        };
        assert!(
            i.storage
                .set_login_settings(
                    &settings,
                    None,
                    AuditEntry::system("test", "settings").into()
                )
                .await
                .unwrap()
        );
        let platform = Platform::answering(answering);
        assert!(
            matches!(
                handler(&i, Some(platform.clone())).handle(&attempt()).await,
                WorkOutcome::Done(_)
            ),
            "{answer:?}"
        );
        let held = i.storage.login_settings().await.unwrap().unwrap();
        assert_eq!(held.revision, 3, "{answer:?}");
        assert_eq!(
            held.pending_comparison.as_ref().map(|p| p.reason),
            Some(ComparisonReason::NotAccepted),
            "{answer:?}"
        );
        assert!(held.admits(Origin::Personal), "{answer:?}");

        // Owed again later: nothing is stated while the comparison waits.
        assert!(matches!(
            handler(&i, Some(platform.clone())).handle(&attempt()).await,
            WorkOutcome::Done(_)
        ));
        assert_eq!(platform.published.lock().unwrap().len(), 1, "{answer:?}");
    }
}

// A recovered site holding its new certificate states nothing until its
// administrator confirms the settings, though the switch was saved
// meanwhile, and admits nobody. The confirmation of the conditions the
// platform holds at
// revision 2 owes a publication that the work delivers: the statement is
// signed under the new certificate, states revision 2 and those
// conditions, and the platform holds it. Bug prevented: a recovered site
// stating unconfirmed settings, restating unchanged conditions at another
// revision, or a confirmation whose publication only queues.
#[tokio::test]
async fn a_confirmed_recovery_states_the_platforms_revision() {
    use sid_core::models::{AcceptedAdmission, EntryAdmission, PlatformAdmissions};
    let i = installed().await;
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site.hold(&i.admin, certificate, vec![]).await.unwrap();
    let record = PlatformAdmissions::new(vec![EntryAdmission {
        mount: i.mount.clone(),
        accepted: Some(AcceptedAdmission {
            revision: 2,
            allow_personal_profiles: true,
            allow_foreign_corporate_profiles: false,
            admitted_sources: Default::default(),
        }),
    }])
    .unwrap();
    assert!(
        i.storage
            .set_login_settings(
                &LoginSettings {
                    pending_comparison: Some(PendingComparison {
                        reason: ComparisonReason::Recovered,
                        platform: Some(record),
                    }),
                    ..LoginSettings::default()
                },
                None,
                AuditEntry::system("test", "settings").into()
            )
            .await
            .unwrap()
    );
    let platform = Platform::answering(|| Ok(Published::Held));
    assert!(matches!(
        handler(&i, Some(platform.clone())).handle(&attempt()).await,
        WorkOutcome::Done(_)
    ));
    assert!(platform.published.lock().unwrap().is_empty());

    let settings = LoginSettingsAdmin::new(i.storage.clone());
    let renamed = settings
        .update(
            &i.admin,
            operation(i.storage.as_ref(), "switch").await,
            UpdateLoginSettingsRequest {
                allow_personal_profiles: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(renamed.comparison.is_some());
    assert!(
        renamed.allow_personal_profiles,
        "the administrator sees the choice"
    );
    let saved = i.storage.login_settings().await.unwrap().unwrap();
    assert!(
        !saved.admits(Origin::Personal),
        "and nobody is admitted yet"
    );
    assert!(matches!(
        handler(&i, Some(platform.clone())).handle(&attempt()).await,
        WorkOutcome::Done(_)
    ));
    assert!(platform.published.lock().unwrap().is_empty());

    let confirmed = settings
        .update(
            &i.admin,
            operation(i.storage.as_ref(), "confirm").await,
            UpdateLoginSettingsRequest {
                expected_revision: renamed.revision,
                confirm_comparison: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(confirmed.revision, 2);
    // Owed: the new certificate's publication and the confirmation's.
    let confirmation = AdmissionPublication::Settings(2).work().id;
    let owed = owed(i.storage.as_ref()).await;
    let owed = owed
        .iter()
        .find(|work| work.id == confirmation)
        .expect("the confirmation's publication");
    assert!(matches!(
        handler(&i, Some(platform.clone())).handle(owed).await,
        WorkOutcome::Done(_)
    ));
    let published = platform.published.lock().unwrap().clone();
    assert_eq!(published.len(), 1, "one entry, one statement");
    let stated = i
        .recipient
        .accept_admission(&published[0], &StatusPolicy::default(), SystemTime::now())
        .await
        .unwrap()
        .admission;
    assert_eq!(stated.revision, 2);
    assert!(stated.allow_personal_profiles);
    assert!(!stated.allow_foreign_corporate_profiles);
    assert_eq!(stated.mount, Mount::parse(&i.mount).unwrap());
    let held = i.storage.login_settings().await.unwrap().unwrap();
    assert_eq!(held.pending_comparison, None);
    assert!(held.admits(Origin::Personal));
}
