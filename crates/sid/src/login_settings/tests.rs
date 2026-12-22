// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::test_support::{administrator, operation, storage, stored_profile};

fn offline(missing: bool, max_stale_seconds: Option<u64>) -> wire::StatusRequirement {
    wire::StatusRequirement {
        offline: Some(wire::OfflineStatusLimits {
            missing,
            max_stale_seconds,
        }),
    }
}

/// The settings an installation is created with are stored as their first
/// revision at a store where none were ever written, exactly as supplied; a
/// repeat writes nothing, and once an administrator closed an admission a
/// repeat leaves it closed. Bug prevented: an installation whose creator's
/// sign-in is refused by defaults its creation meant to replace; or a
/// repeated creation reopening what an administrator closed.
#[tokio::test]
async fn the_initial_settings_are_stored_once() {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let created = || AuditEntry::system("installation", "login_settings.initialize");
    let supplied = || LoginSettings {
        allow_personal_profiles: true,
        ..LoginSettings::default()
    };

    assert!(
        apply_initial(storage.as_ref(), supplied(), created())
            .await
            .unwrap()
    );
    let initial = in_force(storage.as_ref()).await.unwrap();
    assert!(initial.allow_personal_profiles);
    assert!(!initial.allow_foreign_corporate_profiles);
    assert!(initial.admitted_sources.as_slice().is_empty());
    assert_eq!(initial.status_policy, StatusPolicy::default());
    assert_eq!(initial.revision, 1);

    assert!(
        !apply_initial(storage.as_ref(), supplied(), created())
            .await
            .unwrap()
    );
    assert_eq!(in_force(storage.as_ref()).await.unwrap(), initial);

    let admin = administrator(stored_profile(storage.as_ref(), "admin").await);
    let closed = LoginSettingsAdmin::new(storage.clone())
        .update(
            &admin,
            operation(storage.as_ref(), "close-personal").await,
            UpdateLoginSettingsRequest {
                allow_personal_profiles: Some(false),
                expected_revision: initial.revision,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!closed.allow_personal_profiles);
    assert!(
        !apply_initial(storage.as_ref(), supplied(), created())
            .await
            .unwrap()
    );
    let kept = in_force(storage.as_ref()).await.unwrap();
    assert!(!kept.allow_personal_profiles);
    assert_eq!(kept.revision, closed.revision);
}

/// The first settings are the creator's choice, not a constant: settings
/// admitting no Personal Profile are stored as given. Bug prevented: an
/// installation admitting Personal Profiles because the engine chose it,
/// whatever its creator supplied.
#[tokio::test]
async fn the_initial_settings_are_the_creators_choice() {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let closed = LoginSettings {
        allow_personal_profiles: false,
        ..LoginSettings::default()
    };

    assert!(
        apply_initial(
            storage.as_ref(),
            closed,
            AuditEntry::system("installation", "login_settings.initialize"),
        )
        .await
        .unwrap()
    );
    let stored = storage.login_settings().await.unwrap().expect("stored");
    assert!(!stored.allow_personal_profiles);
    assert_eq!(stored.revision, 1);
}

/// An installation that was never configured reads the default policy: a
/// list within its time from the passport's issuer, the authorities above
/// on what is held. A change replaces the policy whole, is the next
/// revision of the settings, leaves the admissions as they were, and reads
/// back as given. Bug prevented: a policy change that silently admits an
/// identity kind, or a relaxed policy read back as the strict one.
#[tokio::test]
async fn the_status_policy_is_read_and_replaced_whole() {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let admin = administrator(stored_profile(storage.as_ref(), "admin").await);
    let settings = LoginSettingsAdmin::new(storage.clone());

    let unset = settings.settings(&admin).await.unwrap();
    assert_eq!(
        unset.status_policy,
        Some(wire::StatusPolicy {
            issuer: Some(wire::StatusRequirement { offline: None }),
            authorities: Some(offline(true, None)),
        })
    );
    assert_eq!(unset.revision, 0);

    let relaxed = wire::StatusPolicy {
        issuer: Some(offline(false, Some(86_400))),
        authorities: Some(wire::StatusRequirement { offline: None }),
    };
    let changed = settings
        .update(
            &admin,
            operation(storage.as_ref(), "policy-1").await,
            UpdateLoginSettingsRequest {
                status_policy: Some(relaxed),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(changed.status_policy, Some(relaxed));
    assert_eq!(changed.revision, 1);
    assert!(!changed.allow_personal_profiles);
    assert!(!changed.allow_foreign_corporate_profiles);
    assert_eq!(settings.settings(&admin).await.unwrap(), changed);
    assert_eq!(
        in_force(storage.as_ref()).await.unwrap().status_policy,
        StatusPolicy {
            issuer: StatusRequirement::Offline(OfflineLimits {
                missing: false,
                max_stale: Some(86_400),
            }),
            authorities: StatusRequirement::Fresh,
        }
    );

    // Another setting changed without naming the policy keeps it.
    let kept = settings
        .update(
            &admin,
            operation(storage.as_ref(), "kinds-1").await,
            UpdateLoginSettingsRequest {
                allow_personal_profiles: Some(true),
                expected_revision: changed.revision,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(kept.status_policy, Some(relaxed));
    assert_eq!(kept.revision, 2);
}

/// A change names both requirements: one left out is refused, never read
/// as the strict one or as the stored one, and nothing is written.
#[tokio::test]
async fn a_policy_change_names_both_requirements() {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let admin = administrator(stored_profile(storage.as_ref(), "admin").await);
    let settings = LoginSettingsAdmin::new(storage.clone());
    for half in [
        wire::StatusPolicy {
            issuer: Some(offline(true, None)),
            authorities: None,
        },
        wire::StatusPolicy {
            issuer: None,
            authorities: Some(offline(true, None)),
        },
    ] {
        let refused = settings
            .update(
                &admin,
                operation(storage.as_ref(), "policy-half").await,
                UpdateLoginSettingsRequest {
                    status_policy: Some(half),
                    ..Default::default()
                },
            )
            .await;
        assert!(matches!(
            refused,
            Err(LoginSettingsError::InvalidField {
                field: "status_policy",
                ..
            })
        ));
    }
    assert_eq!(storage.login_settings().await.unwrap(), None);
}

/// The largest change the settings take, every source named with the longest
/// name of four-byte characters and the widest status policy, is stored with
/// its result, and its retry answers that result. Bug prevented: a valid
/// list refused and rolled back because its recorded result outgrew the
/// store's result limit.
#[tokio::test]
async fn the_largest_change_is_stored_with_its_result() {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let admin = administrator(stored_profile(storage.as_ref(), "admin").await);
    let settings = LoginSettingsAdmin::new(storage.clone());
    let name = "\u{1D538}".repeat(MAX_SOURCE_NAME_CHARS);
    let largest = || UpdateLoginSettingsRequest {
        allow_personal_profiles: Some(true),
        allow_foreign_corporate_profiles: Some(true),
        admitted_source_organizations: Some(wire::AdmittedSourceOrganizations {
            organizations: (0..MAX_ADMITTED_SOURCES)
                .map(|_| wire::AdmittedSourceOrganization {
                    organization: Some(OrgId::generate().into()),
                    name: Some(name.clone()),
                })
                .collect(),
        }),
        status_policy: Some(wire::StatusPolicy {
            issuer: Some(offline(true, Some(u64::MAX))),
            authorities: Some(offline(true, Some(u64::MAX))),
        }),
        ..Default::default()
    };
    let request = largest();

    let stored = settings
        .update(
            &admin,
            operation(storage.as_ref(), "largest").await,
            request.clone(),
        )
        .await
        .expect("the largest valid change is stored");
    assert_eq!(
        stored.admitted_source_organizations.len(),
        MAX_ADMITTED_SOURCES
    );
    assert_eq!(settings.settings(&admin).await.unwrap(), stored);

    let repeated = settings
        .update(
            &admin,
            operation(storage.as_ref(), "largest").await,
            request,
        )
        .await
        .unwrap();
    assert_eq!(repeated, stored);
}

/// Recovered settings: nothing admitted, waiting for comparison with a
/// platform record that holds revision 2 admitting Personal Profiles at
/// one entry and nothing at another; `platform` none stands for a record
/// not brought yet. The site certificate the record was checked against is
/// held.
async fn recovered(storage: &dyn StorageBackend, platform: bool) {
    let held = sid_core::models::SiteEnrollment {
        certificate: vec![0x30, 0x03, 0x02, 0x01, 0x01],
        chain: vec![],
    };
    assert!(
        storage
            .set_site_enrollment(
                &held,
                None,
                AuditEntry::system("test", "site_enrollment").into()
            )
            .await
            .unwrap()
    );
    let record = PlatformAdmissions::new(
        &held.certificate,
        vec![
            sid_core::models::EntryAdmission {
                mount: "https://b.sid.example.com/".into(),
                accepted: Some(sid_core::models::AcceptedAdmission {
                    revision: 2,
                    allow_personal_profiles: true,
                    allow_foreign_corporate_profiles: false,
                    admitted_sources: AdmittedSources::default(),
                }),
            },
            sid_core::models::EntryAdmission {
                mount: "https://b.sid.example.com/work".into(),
                accepted: None,
            },
        ],
    )
    .unwrap();
    let settings = LoginSettings {
        pending_comparison: Some(PendingComparison {
            reason: ComparisonReason::Recovered,
            platform: platform.then_some(record),
        }),
        ..LoginSettings::default()
    };
    assert!(
        storage
            .set_login_settings(
                &settings,
                None,
                AuditEntry::system("test", "login_settings").into()
            )
            .await
            .unwrap()
    );
}

/// How many publications are owed now, claimed from the queue as a worker
/// claims them.
async fn publications_owed(storage: &dyn StorageBackend) -> usize {
    storage
        .claim_work(
            &[
                sid_core::models::WorkKind::new(sid_core::models::SITE_ADMISSION_PUBLICATION_KIND)
                    .unwrap(),
            ],
            "test",
            100,
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap()
        .len()
}

/// Settings waiting for comparison stay waiting through a change that does
/// not confirm them, a status policy change or a rename, and nothing is
/// published; the administrator's explicit confirmation of the conditions
/// the platform holds states them at the platform's revision 2, under the
/// site's current key, and ends the wait. Bug prevented: an unrelated
/// settings change confirming a recovered site's admission, or a recovered
/// site restating unchanged conditions at a reset or bumped revision.
#[tokio::test]
async fn only_an_explicit_confirmation_ends_a_comparison() {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let admin = administrator(stored_profile(storage.as_ref(), "admin").await);
    let settings = LoginSettingsAdmin::new(storage.clone());
    recovered(storage.as_ref(), true).await;

    let unrelated = settings
        .update(
            &admin,
            operation(storage.as_ref(), "policy").await,
            UpdateLoginSettingsRequest {
                status_policy: Some(wire::StatusPolicy {
                    issuer: Some(offline(false, Some(60))),
                    authorities: Some(offline(true, None)),
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let comparison = unrelated.comparison.expect("still waiting");
    assert_eq!(
        comparison.reason,
        i32::from(wire::AdmissionComparisonReason::Recovered)
    );
    assert_eq!(comparison.entries.len(), 2);
    assert_eq!(comparison.entries[0].accepted.as_ref().unwrap().revision, 2);
    assert!(comparison.entries[1].accepted.is_none());
    assert_eq!(publications_owed(storage.as_ref()).await, 0);

    let confirmed = settings
        .update(
            &admin,
            operation(storage.as_ref(), "confirm").await,
            UpdateLoginSettingsRequest {
                allow_personal_profiles: Some(true),
                expected_revision: unrelated.revision,
                confirm_comparison: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(confirmed.comparison, None);
    assert_eq!(confirmed.revision, 2);
    assert!(confirmed.allow_personal_profiles);
    assert_eq!(publications_owed(storage.as_ref()).await, 1);
    assert_eq!(
        in_force(storage.as_ref()).await.unwrap().pending_comparison,
        None
    );
}

/// Confirming changed conditions states them at the revision after the
/// platform's highest, so the platform takes them as newer at every entry.
/// Bug prevented: changed conditions stated at a revision the platform
/// already holds with other conditions, which it refuses as a conflict.
#[tokio::test]
async fn confirmed_changed_conditions_take_the_next_revision() {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let admin = administrator(stored_profile(storage.as_ref(), "admin").await);
    let settings = LoginSettingsAdmin::new(storage.clone());
    recovered(storage.as_ref(), true).await;

    let confirmed = settings
        .update(
            &admin,
            operation(storage.as_ref(), "confirm").await,
            UpdateLoginSettingsRequest {
                confirm_comparison: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(confirmed.revision, 3);
    assert_eq!(publications_owed(storage.as_ref()).await, 1);
}

/// A confirmation is refused with nothing changed while the platform's
/// record was not brought, and while nothing waits. Bug prevented: a
/// recovered site deciding "the platform holds nothing" on its own, or a
/// stray confirmation publishing settings that wait for nothing.
#[tokio::test]
async fn a_confirmation_needs_a_waiting_comparison_and_its_record() {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let admin = administrator(stored_profile(storage.as_ref(), "admin").await);
    let settings = LoginSettingsAdmin::new(storage.clone());
    let confirm = UpdateLoginSettingsRequest {
        confirm_comparison: true,
        ..Default::default()
    };

    let nothing = settings
        .update(
            &admin,
            operation(storage.as_ref(), "nothing").await,
            confirm.clone(),
        )
        .await;
    assert!(matches!(nothing, Err(LoginSettingsError::NothingToConfirm)));

    recovered(storage.as_ref(), false).await;
    let missing = settings
        .update(
            &admin,
            operation(storage.as_ref(), "missing").await,
            confirm,
        )
        .await;
    assert!(matches!(
        missing,
        Err(LoginSettingsError::ComparisonMissing)
    ));
    let held = in_force(storage.as_ref()).await.unwrap();
    assert!(held.pending_comparison.is_some());
    assert_eq!(held.revision, 0);
    assert_eq!(publications_owed(storage.as_ref()).await, 0);
}
