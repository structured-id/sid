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
    type Answering = fn() -> Result<Published, PublishError>;
    let answers: [(Published, Answering); 2] = [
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

// With no settings ever written the site states the defaults; when the
// platform refuses them as superseded, the defaults are marked as waiting
// for comparison like stored settings, so nothing is stated again and a
// record can be brought. Bug prevented: a store restored from a copy taken
// before the first settings write restating refused defaults forever, with
// no comparison a record could be kept with.
#[tokio::test]
async fn refused_default_settings_wait_for_comparison() {
    let i = installed().await;
    assert_eq!(i.storage.login_settings().await.unwrap(), None);
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site.hold(&i.admin, certificate, vec![]).await.unwrap();
    let platform = Platform::answering(|| Ok(Published::Superseded));
    assert!(matches!(
        handler(&i, Some(platform.clone())).handle(&attempt()).await,
        WorkOutcome::Done(_)
    ));
    let held = i.storage.login_settings().await.unwrap().expect("marked");
    assert_eq!(
        held.pending_comparison.as_ref().map(|p| p.reason),
        Some(ComparisonReason::NotAccepted)
    );
    assert!(held.same_admission(&LoginSettings::default()));
    assert!(matches!(
        handler(&i, Some(platform.clone())).handle(&attempt()).await,
        WorkOutcome::Done(_)
    ));
    assert_eq!(platform.published.lock().unwrap().len(), 1);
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
    i.site
        .hold(&i.admin, certificate.clone(), vec![])
        .await
        .unwrap();
    let record = PlatformAdmissions::new(
        &certificate,
        vec![EntryAdmission {
            mount: i.mount.clone(),
            accepted: Some(AcceptedAdmission {
                revision: 2,
                allow_personal_profiles: true,
                allow_foreign_corporate_profiles: false,
                admitted_sources: Default::default(),
            }),
        }],
    )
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
    // Owed: the new certificate's publication, held while the settings
    // waited, and the confirmation's; both state the confirmed settings.
    assert_eq!(run_owed(&i, &platform).await, 2);
    let published = platform.published.lock().unwrap().clone();
    assert_eq!(published.len(), 2, "one entry, one statement each");
    for statement in &published {
        let stated = i
            .recipient
            .accept_admission(statement, &StatusPolicy::default(), SystemTime::now())
            .await
            .unwrap()
            .admission;
        assert_eq!(stated.revision, 2);
        assert!(stated.allow_personal_profiles);
        assert!(!stated.allow_foreign_corporate_profiles);
        assert_eq!(stated.mount, Mount::parse(&i.mount).unwrap());
    }
    let held = i.storage.login_settings().await.unwrap().unwrap();
    assert_eq!(held.pending_comparison, None);
    assert!(held.admits(Origin::Personal));
}

/// Run the publication work owed now through the queue, as the worker does:
/// claim it, hand it to the handler, record it done. The number run.
async fn run_owed(i: &Installed, platform: &Arc<Platform>) -> usize {
    let claimed = owed(i.storage.as_ref()).await;
    for work in &claimed {
        assert!(matches!(
            handler(i, Some(platform.clone())).handle(work).await,
            WorkOutcome::Done(_)
        ));
        assert!(
            i.storage
                .complete_work(work.id, work.generation, None)
                .await
                .unwrap()
        );
    }
    claimed.len()
}

// The platform holds other conditions at revision 2. The administrator
// brings its record, takes its conditions and confirms them: the revision
// stays 2, and the confirmation is published again through the queue,
// though a publication of revision 2 already ran and is done. Replaying the
// same confirmation command owes nothing more. Bug prevented: a
// confirmation at a revision once published silently dropped by the queue,
// so the platform never learns the site's statement under its new key, or
// a revision bumped artificially to get past it.
#[tokio::test]
async fn a_confirmation_is_published_at_a_revision_published_before() {
    use sid_core::models::{AcceptedAdmission, EntryAdmission, PlatformAdmissions};
    let i = installed().await;
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site
        .hold(&i.admin, certificate.clone(), vec![])
        .await
        .unwrap();
    // The platform takes the defaults stated under the new certificate.
    run_owed(&i, &Platform::answering(|| Ok(Published::Held))).await;
    let conflict = Platform::answering(|| Ok(Published::RevisionConflict));

    let settings = LoginSettingsAdmin::new(i.storage.clone());
    let read = settings.settings(&i.admin).await.unwrap();
    let opened = settings
        .update(
            &i.admin,
            operation(i.storage.as_ref(), "open").await,
            UpdateLoginSettingsRequest {
                allow_personal_profiles: Some(true),
                expected_revision: read.revision,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(opened.revision, 1);
    let opened = settings
        .update(
            &i.admin,
            operation(i.storage.as_ref(), "corporate").await,
            UpdateLoginSettingsRequest {
                allow_foreign_corporate_profiles: Some(true),
                expected_revision: opened.revision,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(opened.revision, 2);
    assert_eq!(run_owed(&i, &conflict).await, 2, "revisions 1 and 2");
    let held = i.storage.login_settings().await.unwrap().unwrap();
    assert_eq!(
        held.pending_comparison.as_ref().map(|p| p.reason),
        Some(ComparisonReason::NotAccepted)
    );

    // The record: Personal Profiles only, at revision 2.
    let record = PlatformAdmissions::new(
        &certificate,
        vec![EntryAdmission {
            mount: i.mount.clone(),
            accepted: Some(AcceptedAdmission {
                revision: 2,
                allow_personal_profiles: true,
                allow_foreign_corporate_profiles: false,
                admitted_sources: Default::default(),
            }),
        }],
    )
    .unwrap();
    let brought = LoginSettings {
        pending_comparison: Some(PendingComparison {
            reason: ComparisonReason::NotAccepted,
            platform: Some(record),
        }),
        ..held.clone()
    };
    assert!(
        i.storage
            .set_login_settings(
                &brought,
                Some(&held),
                AuditEntry::system("test", "settings").into()
            )
            .await
            .unwrap()
    );

    let confirm = UpdateLoginSettingsRequest {
        allow_foreign_corporate_profiles: Some(false),
        expected_revision: 2,
        confirm_comparison: true,
        ..Default::default()
    };
    let confirmed = settings
        .update(
            &i.admin,
            operation(i.storage.as_ref(), "confirm").await,
            confirm.clone(),
        )
        .await
        .unwrap();
    assert_eq!(confirmed.revision, 2);
    let held_by_platform = Platform::answering(|| Ok(Published::Held));
    assert_eq!(run_owed(&i, &held_by_platform).await, 1, "the confirmation");
    let published = held_by_platform.published.lock().unwrap().clone();
    assert_eq!(published.len(), 1);
    let stated = i
        .recipient
        .accept_admission(&published[0], &StatusPolicy::default(), SystemTime::now())
        .await
        .unwrap()
        .admission;
    assert_eq!(stated.revision, 2);
    assert!(stated.allow_personal_profiles);
    assert!(!stated.allow_foreign_corporate_profiles);

    let replayed = settings
        .update(
            &i.admin,
            operation(i.storage.as_ref(), "confirm").await,
            confirm,
        )
        .await
        .unwrap();
    assert_eq!(replayed, confirmed);
    assert_eq!(
        run_owed(&i, &held_by_platform).await,
        0,
        "a replay owes nothing"
    );
}

// The platform's refusal arrives after the administrator renamed a source
// organization, which keeps the revision: the settings still stated wait
// for comparison, keeping the new name. A refusal arriving after a newer
// revision landed leaves that revision as it is. Bug prevented: a refusal
// lost because the settings row changed only in its names, ending the work
// with nothing marked, or an old answer marking newer conditions.
#[tokio::test]
async fn a_refusal_marks_the_stated_revision_only() {
    let i = installed().await;
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    i.site.hold(&i.admin, certificate, vec![]).await.unwrap();
    let source = OrgId::generate();
    let stated = LoginSettings {
        allow_foreign_corporate_profiles: true,
        admitted_sources: vec![source].try_into().unwrap(),
        revision: 3,
        ..LoginSettings::default()
    };
    assert!(
        i.storage
            .set_login_settings(&stated, None, AuditEntry::system("test", "settings").into())
            .await
            .unwrap()
    );
    let site = Arc::new(FederationSite::new(
        i.storage.clone(),
        crate::test_support::keys(),
        i.recipient.clone(),
        i.organization,
    ));
    let (read, _) = site.statements().await.unwrap();

    // Renamed meanwhile: the same admission, the same revision.
    let renamed = LoginSettings {
        source_names: stated
            .source_names
            .after(
                &stated.admitted_sources,
                &[(source, Some("Renamed".to_owned()))],
            )
            .unwrap(),
        ..stated.clone()
    };
    assert!(renamed.same_admission(&stated) && renamed != stated);
    assert!(
        i.storage
            .set_login_settings(
                &renamed,
                Some(&stated),
                AuditEntry::system("test", "rename").into()
            )
            .await
            .unwrap()
    );
    site.not_accepted(&read).await.unwrap();
    let held = i.storage.login_settings().await.unwrap().unwrap();
    assert_eq!(
        held.pending_comparison.as_ref().map(|p| p.reason),
        Some(ComparisonReason::NotAccepted)
    );
    assert_eq!(held.source_names, renamed.source_names);

    // A newer revision landed before the answer: left as it is.
    let newer = LoginSettings {
        revision: 4,
        allow_personal_profiles: true,
        pending_comparison: None,
        ..held.clone()
    };
    assert!(
        i.storage
            .set_login_settings(
                &newer,
                Some(&held),
                AuditEntry::system("test", "newer").into()
            )
            .await
            .unwrap()
    );
    site.not_accepted(&read).await.unwrap();
    assert_eq!(i.storage.login_settings().await.unwrap().unwrap(), newer);
}

// A certificate held with the platform's record of the site keeps that
// record, read from the site's own statement, with the settings that wait
// for comparison, whatever they wait for; holding it again changes nothing.
// A record while nothing waits, of another site, or naming other entries is
// refused before anything is written. Bug prevented: a record that goes
// silently unused, an incomplete record taken as the platform holding
// nothing, or a refused record leaving a new certificate held.
#[tokio::test]
async fn a_held_certificate_brings_the_platforms_record_for_comparison() {
    use crate::site_recovery::{RecordError, RecordedAdmissions, RecordedEntry};
    use sid_core::models::{AcceptedAdmission, EntryAdmission, PlatformAdmissions};
    let i = installed().await;
    let certificate = i
        .certificate(i.organization.into_uuid(), &[i.mount.as_str()])
        .await;
    let record = |entries: Vec<RecordedEntry>| RecordedAdmissions {
        organization: i.organization,
        site: site_id(),
        entries,
    };
    let statement = sid_fed::test_support::site_statement(
        sid_fed::test_support::SITE_KEY,
        i.organization.into_uuid(),
        site_id(),
        &i.mount,
        2,
    );
    let full = record(vec![RecordedEntry {
        mount: i.mount.clone(),
        statement: Some(statement),
    }]);
    let hold = |recorded: RecordedAdmissions| {
        i.site
            .hold_with_platform_record(&i.admin, certificate.clone(), vec![], recorded)
    };

    assert!(matches!(
        hold(full.clone()).await,
        Err(FederationSiteError::NothingToCompare)
    ));
    assert_eq!(i.storage.site_enrollment().await.unwrap(), None);

    let waiting = LoginSettings {
        pending_comparison: Some(PendingComparison {
            reason: ComparisonReason::NotAccepted,
            platform: None,
        }),
        ..LoginSettings::default()
    };
    assert!(
        i.storage
            .set_login_settings(
                &waiting,
                None,
                AuditEntry::system("test", "settings").into()
            )
            .await
            .unwrap()
    );
    for (refused, case) in [
        (
            RecordedAdmissions {
                site: Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0d0d),
                ..full.clone()
            },
            "another site",
        ),
        (record(vec![]), "no entry"),
    ] {
        assert!(
            matches!(
                hold(refused).await,
                Err(FederationSiteError::Record(
                    RecordError::AnotherSite | RecordError::OtherMounts { .. }
                ))
            ),
            "{case}"
        );
        assert_eq!(i.storage.site_enrollment().await.unwrap(), None, "{case}");
    }

    hold(full.clone()).await.unwrap();
    hold(full).await.unwrap();
    let kept = i.storage.login_settings().await.unwrap().unwrap();
    assert_eq!(
        kept.pending_comparison,
        Some(PendingComparison {
            reason: ComparisonReason::NotAccepted,
            platform: Some(
                PlatformAdmissions::new(
                    &certificate,
                    vec![EntryAdmission {
                        mount: i.mount.clone(),
                        accepted: Some(AcceptedAdmission {
                            revision: 2,
                            allow_personal_profiles: true,
                            allow_foreign_corporate_profiles: false,
                            admitted_sources: Default::default(),
                        }),
                    }]
                )
                .unwrap()
            ),
        })
    );
    let held = i.storage.site_enrollment().await.unwrap().unwrap();

    // Another certificate held in its place: the record checked against the
    // replaced one is dropped, and it is not kept for a certificate it was
    // not checked against.
    let other = SiteEnrollment {
        certificate: vec![0x30, 0x00],
        chain: vec![],
    };
    assert!(
        i.storage
            .set_site_enrollment(
                &other,
                Some(&held),
                AuditEntry::system("test", "other").into()
            )
            .await
            .unwrap()
    );
    i.site
        .hold(&i.admin, certificate.clone(), vec![])
        .await
        .unwrap();
    let dropped = i.storage.login_settings().await.unwrap().unwrap();
    assert_eq!(
        dropped.pending_comparison,
        Some(PendingComparison {
            reason: ComparisonReason::NotAccepted,
            platform: None,
        })
    );
    let kept_platform = kept.pending_comparison.unwrap().platform;
    assert_eq!(
        keep_platform_record(i.storage.as_ref(), &other, kept_platform, || {
            AuditEntry::system("test", "keep")
        })
        .await
        .unwrap(),
        RecordKept::AnotherEnrollment
    );
    assert_eq!(i.storage.login_settings().await.unwrap().unwrap(), dropped);
}
