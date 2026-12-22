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
