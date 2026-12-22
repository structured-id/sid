// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's stored login settings.
//!
//! Needs a backend whose settings and policies were never set (an isolated
//! schema or a fresh database): the scenarios start from the unset state.

use super::test_audit;
use sid_core::models::{
    AdmittedSources, EnrollmentMode, EnrollmentPolicy, InviteConfig, LoginSettings, OrgId,
};
use sid_plugin::storage::StorageBackend;

/// The two admissions with no source organization named.
fn kinds(personal: bool, corporate: bool) -> LoginSettings {
    LoginSettings {
        allow_personal_profiles: personal,
        allow_foreign_corporate_profiles: corporate,
        ..LoginSettings::default()
    }
}

fn neither() -> LoginSettings {
    kinds(false, false)
}

fn personal_only() -> LoginSettings {
    kinds(true, false)
}

fn corporate_only() -> LoginSettings {
    kinds(false, true)
}

fn both() -> LoginSettings {
    kinds(true, true)
}

/// A reference account of an outside identity admitted from `origin`, with
/// one live session; returns the account and that session.
async fn admitted_with_session(
    backend: &dyn StorageBackend,
    origin: sid_core::models::Origin,
) -> (
    sid_core::models::ProfileId,
    sid_core::models::session::SessionId,
) {
    use sid_core::models::{
        NewRegistration, Principal, Profile, ProfileType, RegistrationTarget, SourceRecording,
    };
    let mut profile = Profile::new(None::<&str>);
    profile.profile_type = ProfileType::Federated;
    let principal = Principal::new_admitted_subject(
        profile.id,
        "https://source.sid.example.com/i/r",
        &uuid::Uuid::now_v7().to_string(),
        origin,
    );
    backend
        .register_profile(
            &NewRegistration {
                profile: profile.clone(),
                principal,
                email: None,
                phone: None,
                credential: None,
                source: None,
                target: RegistrationTarget::NewProfile,
                history: None,
                enrollment: None,
                source_recording: SourceRecording::AsGiven,
                webauthn_user_handle: None,
            },
            test_audit(),
        )
        .await
        .unwrap();
    (profile.id, live_session(backend, profile.id).await)
}

/// One live session of `profile`.
async fn live_session(
    backend: &dyn StorageBackend,
    profile: sid_core::models::ProfileId,
) -> sid_core::models::session::SessionId {
    let session = sid_core::models::session::Session::new(
        profile,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    backend
        .create_session_atomic(&session, 0, None, test_audit())
        .await
        .unwrap();
    session.id
}

/// A write that narrows admission ends, with it, the sessions of exactly
/// the outside identities it no longer admits: removing source A ends A's
/// session and keeps a Personal one, another source's and the
/// installation's own account's (whose trusted issuer's subject names no
/// source); switching Personal off then ends the Personal one. The
/// accounts and assignments stay, a later session of A's account is not
/// ended again by an unrelated write, and admitting A again revives
/// nothing. Bug prevented: a withdrawn source's sessions living on, or a
/// narrowing ending sessions of origins still admitted or of own Profiles.
pub async fn test_a_narrowing_write_ends_only_the_withdrawn_sessions(backend: &dyn StorageBackend) {
    use sid_core::models::Origin;
    let (a, b) = (OrgId::generate(), OrgId::generate());
    let admitting = LoginSettings {
        allow_personal_profiles: true,
        allow_foreign_corporate_profiles: true,
        admitted_sources: AdmittedSources::try_from(vec![a, b]).unwrap(),
        revision: 1,
        ..LoginSettings::default()
    };
    let stored = backend.login_settings().await.unwrap();
    assert!(
        backend
            .set_login_settings(&admitting, stored.as_ref(), test_audit())
            .await
            .unwrap()
    );
    let (from_a, a_session) = admitted_with_session(backend, Origin::Corporate(a)).await;
    let (_, b_session) = admitted_with_session(backend, Origin::Corporate(b)).await;
    let (_, personal_session) = admitted_with_session(backend, Origin::Personal).await;
    // The installation's own Corporate Profile, signing in through its own
    // trusted issuer's subject.
    let mut own = super::create_test_profile("own-work");
    own.profile_type = sid_core::models::ProfileType::Corporate;
    backend.create_profile(&own, test_audit()).await.unwrap();
    backend
        .save_principal(
            &sid_core::models::Principal::new_federated_subject(
                own.id,
                "https://source.sid.example.com/i/r",
                &uuid::Uuid::now_v7().to_string(),
            ),
            test_audit(),
        )
        .await
        .unwrap();
    let own_session = live_session(backend, own.id).await;
    let live = |id| async move { backend.get_session(id).await.unwrap().is_some() };

    // Source A withdrawn.
    let without_a = LoginSettings {
        admitted_sources: AdmittedSources::try_from(vec![b]).unwrap(),
        revision: 2,
        ..admitting.clone()
    };
    assert!(
        backend
            .set_login_settings(&without_a, Some(&admitting), test_audit())
            .await
            .unwrap()
    );
    assert!(!live(a_session).await, "A's session ends");
    for kept in [b_session, personal_session, own_session] {
        assert!(live(kept).await, "a still admitted session stays");
    }
    assert!(backend.get_profile(from_a).await.unwrap().is_some());

    // Personal switched off.
    let no_personal = LoginSettings {
        allow_personal_profiles: false,
        revision: 3,
        ..without_a.clone()
    };
    assert!(
        backend
            .set_login_settings(&no_personal, Some(&without_a), test_audit())
            .await
            .unwrap()
    );
    assert!(!live(personal_session).await, "the Personal session ends");
    assert!(live(b_session).await && live(own_session).await);

    // A admitted again: nothing ended comes back.
    let again = LoginSettings {
        admitted_sources: AdmittedSources::try_from(vec![a, b]).unwrap(),
        revision: 4,
        ..no_personal.clone()
    };
    assert!(
        backend
            .set_login_settings(&again, Some(&no_personal), test_audit())
            .await
            .unwrap()
    );
    assert!(!live(a_session).await && !live(personal_session).await);
}

/// Unset reads as none (the defaults then apply, decided by the caller); each
/// of the four combinations reads back as written, and a write replaces the
/// stored record whole: one admission never carries over into the other.
pub async fn test_login_settings_stored_and_replaced(backend: &dyn StorageBackend) {
    let mut stored = None;
    assert_eq!(backend.login_settings().await.unwrap(), stored);
    for written in [personal_only(), corporate_only(), both(), neither()] {
        assert!(
            backend
                .set_login_settings(&written, stored.as_ref(), test_audit())
                .await
                .unwrap()
        );
        stored = Some(written);
        assert_eq!(backend.login_settings().await.unwrap(), stored);
    }
}

/// The admitted source organizations and the revision read back exactly as
/// written: the set whole and in id order, an empty set as empty, never as
/// the one stored before. A write expecting the same switches with another
/// set or revision is a stale read like any other. Bug prevented: a set that
/// survives its own removal, an organization lost or added by the stored
/// form, a change decided on an older set overwriting a newer one.
pub async fn test_login_settings_keep_admitted_sources(backend: &dyn StorageBackend) {
    let sources = |ids: Vec<OrgId>| AdmittedSources::try_from(ids).unwrap();
    let (a, b, c) = (OrgId::generate(), OrgId::generate(), OrgId::generate());
    let with = |ids: Vec<OrgId>, revision: u64| LoginSettings {
        admitted_sources: sources(ids),
        revision,
        ..corporate_only()
    };

    // Local names of two of the three, one outside ASCII.
    let first = LoginSettings {
        source_names: sid_core::models::SourceNames::try_from(vec![
            (c, "Gamma".to_owned()),
            (a, "Альфа".to_owned()),
        ])
        .unwrap(),
        ..with(vec![c, a, b], 1)
    };
    assert!(
        backend
            .set_login_settings(&first, None, test_audit())
            .await
            .unwrap()
    );
    let read = backend.login_settings().await.unwrap().unwrap();
    assert_eq!(read, first);
    assert_eq!(read.admitted_sources.as_slice().len(), 3);
    assert!(read.admitted_sources.as_slice().is_sorted());
    assert_eq!(read.revision, 1);

    assert_eq!(read.source_names.get(a), Some("Альфа"));
    assert_eq!(read.source_names.get(b), None);

    // The same switches read with another set, at another revision, or
    // without the names, are not what is stored: nothing is written.
    for stale in [
        with(vec![a, b], 1),
        with(vec![c, a, b], 2),
        with(vec![c, a, b], 1),
    ] {
        assert!(
            !backend
                .set_login_settings(&with(Vec::new(), 2), Some(&stale), test_audit())
                .await
                .unwrap(),
            "{stale:?}"
        );
    }
    assert_eq!(backend.login_settings().await.unwrap(), Some(first.clone()));

    // One organization is removed, then all of them.
    let second = with(vec![a, c], 2);
    assert!(
        backend
            .set_login_settings(&second, Some(&first), test_audit())
            .await
            .unwrap()
    );
    assert_eq!(
        backend.login_settings().await.unwrap(),
        Some(second.clone())
    );
    let third = with(Vec::new(), 3);
    assert!(
        backend
            .set_login_settings(&third, Some(&second), test_audit())
            .await
            .unwrap()
    );
    let read = backend.login_settings().await.unwrap().unwrap();
    assert!(read.admitted_sources.as_slice().is_empty());
    assert_eq!(read, third);
}

/// The status policy reads back exactly as written, in each of its shapes:
/// the strict requirement, an offline one that permits a missing list, one
/// that does not, with and without a limit on the age of an expired list.
/// A write expecting the same settings under another policy is a stale read.
/// Bug prevented: a stored policy read back as a more permissive one (an
/// absent limit read as no limit, or a strict requirement as offline), or a
/// change decided on an older policy overwriting a newer one.
pub async fn test_login_settings_keep_the_status_policy(backend: &dyn StorageBackend) {
    use sid_core::models::{OfflineLimits, StatusPolicy, StatusRequirement};
    let offline =
        |missing, max_stale| StatusRequirement::Offline(OfflineLimits { missing, max_stale });
    let policies = [
        StatusPolicy::default(),
        StatusPolicy {
            issuer: StatusRequirement::Fresh,
            authorities: StatusRequirement::Fresh,
        },
        StatusPolicy {
            issuer: offline(true, None),
            authorities: offline(false, Some(0)),
        },
        StatusPolicy {
            issuer: offline(false, Some(86_400)),
            authorities: offline(true, Some(u64::MAX)),
        },
    ];
    let mut stored: Option<LoginSettings> = None;
    for (revision, policy) in (1..).zip(policies) {
        let written = LoginSettings {
            status_policy: policy,
            revision,
            ..personal_only()
        };
        assert!(
            backend
                .set_login_settings(&written, stored.as_ref(), test_audit())
                .await
                .unwrap()
        );
        assert_eq!(
            backend.login_settings().await.unwrap(),
            Some(written.clone())
        );
        stored = Some(written);
    }
    // The stored settings read under the default policy are not the stored
    // ones: nothing is written over them.
    let stored = stored.unwrap();
    let stale = LoginSettings {
        status_policy: StatusPolicy::default(),
        ..stored.clone()
    };
    assert!(
        !backend
            .set_login_settings(&neither(), Some(&stale), test_audit())
            .await
            .unwrap()
    );
    assert_eq!(backend.login_settings().await.unwrap(), Some(stored));
}

/// A write replaces exactly the settings its caller read: against any other
/// stored state it writes nothing and leaves the epoch where it was, so a
/// change of one admission decided on a stale read never overwrites a change
/// of the other. Two writers starting from the same read end with one of
/// them refused.
pub async fn test_login_settings_replace_only_what_was_read(backend: &dyn StorageBackend) {
    // Nothing stored: a write expecting stored settings is refused.
    assert!(
        !backend
            .set_login_settings(&both(), Some(&neither()), test_audit())
            .await
            .unwrap()
    );
    assert_eq!(backend.login_settings().await.unwrap(), None);
    assert_eq!(backend.export_login_policy_epoch().await.unwrap(), None);

    assert!(
        backend
            .set_login_settings(&personal_only(), None, test_audit())
            .await
            .unwrap()
    );
    let epoch = backend.export_login_policy_epoch().await.unwrap();

    // Stale reads: never set, and settings that are not the stored ones.
    for stale in [None, Some(corporate_only()), Some(neither())] {
        assert!(
            !backend
                .set_login_settings(&both(), stale.as_ref(), test_audit())
                .await
                .unwrap(),
            "{stale:?}"
        );
    }
    assert_eq!(
        backend.login_settings().await.unwrap(),
        Some(personal_only())
    );
    assert_eq!(backend.export_login_policy_epoch().await.unwrap(), epoch);

    // Two administrators read the same settings and each turns on another
    // admission: one write lands, the other is told to read again.
    let (read, one, other) = (personal_only(), both(), neither());
    let (first, second) = tokio::join!(
        backend.set_login_settings(&one, Some(&read), test_audit()),
        backend.set_login_settings(&other, Some(&read), test_audit()),
    );
    // The one that did not land is refused, never failed: its caller reads
    // again and decides again.
    let landed = [first.unwrap(), second.unwrap()];
    assert_eq!(landed.iter().filter(|l| **l).count(), 1, "{landed:?}");
    let stored = backend.login_settings().await.unwrap();
    assert_eq!(stored, Some(if landed[0] { one } else { other }));
}

/// The very first change races too: of several administrators changing the
/// settings of an installation that has none, one write lands and each other
/// is refused, without an error, however the store makes its first record.
pub async fn test_first_login_settings_write_races_without_failing(backend: &dyn StorageBackend) {
    let attempts = [personal_only(), corporate_only(), both(), neither()];
    let outcomes = futures::future::join_all(
        attempts
            .iter()
            .map(|written| backend.set_login_settings(written, None, test_audit())),
    )
    .await;
    let landed: Vec<bool> = outcomes
        .into_iter()
        .map(|outcome| outcome.expect("a refused first write is not a failure"))
        .collect();
    assert_eq!(landed.iter().filter(|l| **l).count(), 1, "{landed:?}");
    let winner = attempts[landed.iter().position(|l| *l).unwrap()].clone();
    assert_eq!(backend.login_settings().await.unwrap(), Some(winner));
    assert_eq!(backend.export_login_policy_epoch().await.unwrap(), Some(1));
}

/// Moved settings are stored as they were, with their source organizations
/// and revision, and advance no epoch (the epoch moves as a record of its
/// own); the same settings imported again are a repeat, other ones conflict
/// and change nothing.
pub async fn test_login_settings_import_keeps_the_epoch(backend: &dyn StorageBackend) {
    let source = OrgId::generate();
    let moved = LoginSettings {
        admitted_sources: AdmittedSources::try_from(vec![source]).unwrap(),
        revision: 7,
        source_names: sid_core::models::SourceNames::try_from(vec![(source, "Acme".to_owned())])
            .unwrap(),
        ..corporate_only()
    };
    assert!(
        backend
            .import_login_settings(&moved, test_audit())
            .await
            .unwrap()
    );
    assert_eq!(backend.login_settings().await.unwrap(), Some(moved.clone()));
    assert_eq!(backend.export_login_policy_epoch().await.unwrap(), None);

    assert!(
        !backend
            .import_login_settings(&moved, test_audit())
            .await
            .unwrap()
    );
    // The same switches without the source organization are other settings.
    for other in [both(), corporate_only()] {
        assert!(matches!(
            backend.import_login_settings(&other, test_audit()).await,
            Err(sid_core::Error::Conflict(_))
        ));
    }
    assert_eq!(backend.login_settings().await.unwrap(), Some(moved));
}

/// Every change of what the login settings admit or of their status policy
/// advances the installation's login policy epoch, the first one starting
/// it, so a sign-in decided under the earlier settings no longer commits. A
/// write of the stored settings unchanged, or one that changes only the
/// local names of the admitted organizations, decides no sign-in
/// differently: it is stored, and the epoch and every session stay. Bug
/// prevented: a repeat or a rename failing the sign-ins in progress, or a
/// change of admission that a sign-in decided before it still commits under.
pub async fn test_login_settings_advance_the_login_policy_epoch(backend: &dyn StorageBackend) {
    use sid_core::models::{Origin, SourceNames};
    assert_eq!(backend.export_login_policy_epoch().await.unwrap(), None);
    let a = OrgId::generate();
    let admitting_a = LoginSettings {
        admitted_sources: AdmittedSources::try_from(vec![a]).unwrap(),
        revision: 2,
        ..corporate_only()
    };
    let (mut stored, mut last) = (None, 0);
    for written in [personal_only(), admitting_a.clone()] {
        assert!(
            backend
                .set_login_settings(&written, stored.as_ref(), test_audit())
                .await
                .unwrap()
        );
        stored = Some(written);
        let epoch = backend
            .export_login_policy_epoch()
            .await
            .unwrap()
            .expect("a login settings write starts the epoch");
        assert!(epoch > last, "epoch {epoch} after {last}");
        last = epoch;
    }

    // The stored settings written again unchanged decide nothing anew.
    assert!(
        backend
            .set_login_settings(&admitting_a, Some(&admitting_a), test_audit())
            .await
            .unwrap()
    );
    assert_eq!(
        backend.export_login_policy_epoch().await.unwrap(),
        Some(last)
    );

    // A is renamed while one of its identities is signed in.
    let (_, session) = admitted_with_session(backend, Origin::Corporate(a)).await;
    let renamed = LoginSettings {
        source_names: SourceNames::try_from(vec![(a, "Acme".to_owned())]).unwrap(),
        ..admitting_a.clone()
    };
    assert!(
        backend
            .set_login_settings(&renamed, Some(&admitting_a), test_audit())
            .await
            .unwrap()
    );
    assert_eq!(backend.login_settings().await.unwrap(), Some(renamed));
    assert_eq!(
        backend.export_login_policy_epoch().await.unwrap(),
        Some(last)
    );
    assert!(backend.get_session(session).await.unwrap().is_some());
}

/// Login settings and the enrollment policy are records of their own: saving
/// either leaves the other exactly as stored, in both orders, and an
/// enrollment policy stored before any login settings does not make them
/// read as set.
pub async fn test_login_settings_and_enrollment_policy_are_independent(
    backend: &dyn StorageBackend,
) {
    let enrollment = |mode| EnrollmentPolicy {
        mode,
        invite: InviteConfig {
            default_max_uses: 3,
            default_expiry_hours: 48,
        },
        allowed_domains: Vec::new(),
        track_source: true,
    };
    let invite_only = enrollment(EnrollmentMode::InviteOnly);
    backend
        .set_enrollment_policy(&invite_only, test_audit())
        .await
        .unwrap();
    assert_eq!(backend.login_settings().await.unwrap(), None);

    assert!(
        backend
            .set_login_settings(&corporate_only(), None, test_audit())
            .await
            .unwrap()
    );
    assert_eq!(
        backend.enrollment_policy().await.unwrap(),
        Some(invite_only)
    );

    let admin_only = enrollment(EnrollmentMode::AdminOnly);
    backend
        .set_enrollment_policy(&admin_only, test_audit())
        .await
        .unwrap();
    assert_eq!(
        backend.login_settings().await.unwrap(),
        Some(corporate_only())
    );

    assert!(
        backend
            .set_login_settings(&personal_only(), Some(&corporate_only()), test_audit())
            .await
            .unwrap()
    );
    assert_eq!(backend.enrollment_policy().await.unwrap(), Some(admin_only));
    assert_eq!(
        backend.login_settings().await.unwrap(),
        Some(personal_only())
    );
}
