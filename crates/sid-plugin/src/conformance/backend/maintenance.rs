// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's maintenance setting and the barrier every mutation
//! commit passes.
//!
//! Needs a backend whose setting was never moved: the scenarios start from
//! the initial OFF at revision 0.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::sync::Mutex;

use super::{create_test_profile, test_audit};
use sid_core::models::{
    MaintenanceLevel, MaintenanceState, MaintenanceTransition, MutationPurpose, ProfileId,
};
use sid_plugin::storage::StorageBackend;

fn state(level: MaintenanceLevel, revision: u64) -> MaintenanceState {
    MaintenanceState { level, revision }
}

/// A unique username for a scenario's profile.
fn username(tag: &str) -> String {
    format!("{tag}-{}", uuid::Uuid::new_v4().simple())
}

/// A new store reads OFF at revision 0. A transition commits only at its
/// expected revision and advances it; a stale one writes nothing and answers
/// the stored setting. Bug prevented: two operators each switching a level
/// from the same read, one silently undoing the other.
pub async fn test_maintenance_moves_only_from_its_revision(backend: &dyn StorageBackend) {
    assert_eq!(
        backend.maintenance_state().await.unwrap(),
        MaintenanceState::INITIAL
    );
    let raised = backend
        .set_maintenance_state(MaintenanceLevel::Backup, 0, None, test_audit())
        .await
        .unwrap();
    assert_eq!(
        raised,
        MaintenanceTransition::Set(state(MaintenanceLevel::Backup, 1))
    );
    let stale = backend
        .set_maintenance_state(MaintenanceLevel::Off, 0, None, test_audit())
        .await
        .unwrap();
    assert_eq!(
        stale,
        MaintenanceTransition::Stale(state(MaintenanceLevel::Backup, 1))
    );
    assert_eq!(
        backend.maintenance_state().await.unwrap(),
        state(MaintenanceLevel::Backup, 1)
    );
    let full = backend
        .set_maintenance_state(MaintenanceLevel::Full, 1, None, test_audit())
        .await
        .unwrap();
    assert_eq!(
        full,
        MaintenanceTransition::Set(state(MaintenanceLevel::Full, 2))
    );
    let off = backend
        .set_maintenance_state(MaintenanceLevel::Off, 2, None, test_audit())
        .await
        .unwrap();
    assert_eq!(
        off,
        MaintenanceTransition::Set(state(MaintenanceLevel::Off, 3))
    );
}

/// Under BACKUP and FULL a change commits nothing and is refused as
/// maintenance, while a sign-in write and the use of an issued credential
/// still commit; back at OFF the change commits. Bug prevented: a backup
/// taken while changes still land, or a backup level that locks every user
/// out of signing in.
pub async fn test_maintenance_refuses_changes_and_keeps_sign_in(backend: &dyn StorageBackend) {
    let mut revision = 0;
    for level in [MaintenanceLevel::Backup, MaintenanceLevel::Full] {
        let MaintenanceTransition::Set(set) = backend
            .set_maintenance_state(level, revision, None, test_audit())
            .await
            .unwrap()
        else {
            panic!("the transition from revision {revision} must commit");
        };
        revision = set.revision;

        let change = create_test_profile(&username("change"));
        let refused = backend.create_profile(&change, test_audit()).await;
        assert!(
            matches!(refused, Err(sid_core::Error::Maintenance(_))),
            "a change under {level:?} must be refused as maintenance: {refused:?}"
        );
        assert!(backend.get_profile(change.id).await.unwrap().is_none());

        for purpose in [MutationPurpose::SignIn, MutationPurpose::IssuedCredential] {
            let kept = create_test_profile(&username("kept"));
            backend
                .create_profile(&kept, test_audit().for_purpose(purpose))
                .await
                .unwrap();
            assert!(backend.get_profile(kept.id).await.unwrap().is_some());
        }
    }
    backend
        .set_maintenance_state(MaintenanceLevel::Off, revision, None, test_audit())
        .await
        .unwrap();
    let change = create_test_profile(&username("after"));
    backend.create_profile(&change, test_audit()).await.unwrap();
    assert!(backend.get_profile(change.id).await.unwrap().is_some());
}

/// Writers commit changes while a transition raises BACKUP. Every attempt
/// either commits or is refused as maintenance, and each attempt answered as
/// committed was already visible when the transition returned: no change
/// lands after the barrier, and every change before it is complete. Bug
/// prevented: a writer that read OFF before the transition committing after
/// it, past the start of a backup.
pub async fn test_concurrent_changes_never_commit_past_the_barrier(backend: &dyn StorageBackend) {
    const WRITERS: usize = 8;
    // Every profile a writer tried, registered before its attempt starts.
    let attempted: Mutex<Vec<ProfileId>> = Mutex::new(Vec::new());
    let raised_flag = AtomicBool::new(false);
    let commits = AtomicUsize::new(0);

    let writer = |n: usize| {
        let attempted = &attempted;
        let raised_flag = &raised_flag;
        let commits = &commits;
        async move {
            let mut committed = Vec::new();
            loop {
                let profile = create_test_profile(&username(&format!("w{n}")));
                attempted.lock().await.push(profile.id);
                match backend.create_profile(&profile, test_audit()).await {
                    Ok(()) => {
                        commits.fetch_add(1, Ordering::Release);
                        committed.push(profile.id);
                    }
                    Err(sid_core::Error::Maintenance(_)) => return committed,
                    Err(e) => panic!("a racing change must commit or meet the barrier: {e:?}"),
                }
                // A writer that saw no refusal stops on its own once the
                // transition returned and its last attempt was answered.
                if raised_flag.load(Ordering::Acquire) {
                    return committed;
                }
            }
        }
    };
    let transition = async {
        // The barrier goes up once writers are committing, whatever the
        // speed of the store.
        while commits.load(Ordering::Acquire) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let raised = backend
            .set_maintenance_state(MaintenanceLevel::Backup, 0, None, test_audit())
            .await
            .unwrap();
        // What is visible now is everything that committed before the
        // transition: every attempt registered so far, looked up at once.
        let tried: Vec<ProfileId> = attempted.lock().await.clone();
        let mut visible = HashSet::new();
        for id in tried {
            if backend.get_profile(id).await.unwrap().is_some() {
                visible.insert(id);
            }
        }
        raised_flag.store(true, Ordering::Release);
        (raised, visible)
    };
    let writers = futures::future::join_all((0..WRITERS).map(writer));
    let (committed, (raised, visible_at_return)) = futures::join!(writers, transition);

    assert_eq!(
        raised,
        MaintenanceTransition::Set(state(MaintenanceLevel::Backup, 1))
    );
    let committed: Vec<ProfileId> = committed.into_iter().flatten().collect();
    assert!(
        !committed.is_empty(),
        "the writers committed before the barrier"
    );
    for id in &committed {
        assert!(
            visible_at_return.contains(id),
            "profile {id} was answered as committed but was not visible when the barrier went up"
        );
    }
    let late = create_test_profile(&username("late"));
    assert!(matches!(
        backend.create_profile(&late, test_audit()).await,
        Err(sid_core::Error::Maintenance(_))
    ));
}

/// A holder that raised BACKUP at one revision releases only that revision:
/// once an operator moved the setting on (to FULL here), the holder's
/// release is stale and the operator's level stays. The store names the
/// holder with the revision it raised and with no later one, so a holder
/// that lost its reply finds out from the store whether the level is its own.
/// Bug prevented: a backup finishing and switching off a maintenance an
/// operator started meanwhile, or unable to tell its own BACKUP from one the
/// operator set again.
pub async fn test_maintenance_holder_releases_only_its_revision(backend: &dyn StorageBackend) {
    let holding = |state, holder: Option<&str>| sid_core::models::MaintenanceHolding {
        state,
        holder: holder.map(str::to_owned),
    };
    assert_eq!(
        backend.maintenance_holding().await.unwrap(),
        holding(MaintenanceState::INITIAL, None)
    );
    let MaintenanceTransition::Set(held) = backend
        .set_maintenance_state(
            MaintenanceLevel::Backup,
            0,
            Some("backup_run:r1"),
            test_audit(),
        )
        .await
        .unwrap()
    else {
        panic!("raising from the initial setting must commit");
    };
    assert_eq!(
        backend.maintenance_holding().await.unwrap(),
        holding(held, Some("backup_run:r1"))
    );
    // The operator sets BACKUP again: the same level, no longer the holder's.
    let MaintenanceTransition::Set(again) = backend
        .set_maintenance_state(MaintenanceLevel::Backup, held.revision, None, test_audit())
        .await
        .unwrap()
    else {
        panic!("the operator's transition must commit");
    };
    assert_eq!(
        backend.maintenance_holding().await.unwrap(),
        holding(again, None)
    );
    backend
        .set_maintenance_state(MaintenanceLevel::Full, again.revision, None, test_audit())
        .await
        .unwrap();
    let release = backend
        .set_maintenance_state(MaintenanceLevel::Off, held.revision, None, test_audit())
        .await
        .unwrap();
    assert_eq!(
        release,
        MaintenanceTransition::Stale(state(MaintenanceLevel::Full, 3))
    );
    assert_eq!(
        backend.maintenance_state().await.unwrap(),
        state(MaintenanceLevel::Full, 3)
    );
}

/// Background expiry of channel proofs is a change: under BACKUP it commits
/// nothing and is refused as maintenance, back at OFF it lapses the proof.
/// Bug prevented: a background job rewriting principals after the barrier
/// went up, so a backup taken under BACKUP misses or tears the change.
pub async fn test_maintenance_holds_proof_expiry(backend: &dyn StorageBackend) {
    use sid_core::models::{Principal, PrincipalType};

    let holder = create_test_profile(&username("lapsing"));
    backend.create_profile(&holder, test_audit()).await.unwrap();
    let value = format!("lapsing{}@sid.example.com", uuid::Uuid::now_v7().simple());
    let mut principal = Principal::new_email(holder.id, &value);
    principal.verified = true;
    principal.verified_at = Some(jiff::Timestamp::now() - jiff::SignedDuration::from_hours(48));
    principal.verification_expires =
        Some(jiff::Timestamp::now() - jiff::SignedDuration::from_hours(1));
    backend
        .save_principal(&principal, test_audit())
        .await
        .unwrap();
    async fn verified(backend: &dyn StorageBackend, value: &str) -> bool {
        backend
            .get_principal_by_value(PrincipalType::Email, value)
            .await
            .unwrap()
            .expect("the principal is stored")
            .verified
    }

    backend
        .set_maintenance_state(MaintenanceLevel::Backup, 0, None, test_audit())
        .await
        .unwrap();
    let refused = backend.expire_principal_verifications(test_audit()).await;
    assert!(
        matches!(refused, Err(sid_core::Error::Maintenance(_))),
        "{refused:?}"
    );
    assert!(
        verified(backend, &value).await,
        "the proof lapsed under BACKUP"
    );

    backend
        .set_maintenance_state(MaintenanceLevel::Off, 1, None, test_audit())
        .await
        .unwrap();
    assert!(
        backend
            .expire_principal_verifications(test_audit())
            .await
            .unwrap()
            >= 1
    );
    assert!(!verified(backend, &value).await);
}

/// The platform CA set already held, applied again under BACKUP and FULL, is
/// held and writes nothing, its audit entry included, and so does the same
/// revision signed earlier; a set that would change what is held is still a
/// change. Bug prevented: an installation restarted during a backup failing
/// to start because holding the set its build carries, unchanged or signed
/// before the held one, was refused as a change.
pub async fn test_maintenance_keeps_the_held_platform_ca_set(backend: &dyn StorageBackend) {
    use sid_plugin::platform_ca::PlatformCaState::{Active, VerificationOnly};
    use sid_plugin::platform_ca::{Applied, PlatformCa, PlatformCaError, PlatformCaSet};

    let ca = |generation: u32, state, overlap_end| PlatformCa {
        generation,
        certificate: vec![generation as u8; 32],
        state,
        overlap_end,
    };
    let set = |revision, generations| PlatformCaSet {
        revision,
        generations,
        issued_at: 1_800_000_000,
        next_update: 1_800_003_600,
    };
    let held = set(
        1,
        vec![
            ca(2, Active, None),
            ca(1, VerificationOnly, Some(1_800_000_600)),
        ],
    );
    assert_eq!(
        backend
            .apply_platform_cas(&held, test_audit())
            .await
            .unwrap(),
        Applied::Current
    );
    let before = backend.export_platform_cas().await.unwrap();
    let mut revision = 0;
    for level in [MaintenanceLevel::Backup, MaintenanceLevel::Full] {
        let MaintenanceTransition::Set(raised) = backend
            .set_maintenance_state(level, revision, None, test_audit())
            .await
            .unwrap()
        else {
            panic!("the transition must commit");
        };
        revision = raised.revision;
        assert_eq!(
            backend
                .apply_platform_cas(&held, test_audit())
                .await
                .unwrap(),
            Applied::Current,
            "{level:?}"
        );
        assert_eq!(backend.export_platform_cas().await.unwrap(), before);
        let carried = PlatformCaSet {
            issued_at: held.issued_at - 60,
            next_update: held.next_update - 60,
            ..held.clone()
        };
        assert_eq!(
            backend
                .apply_platform_cas(&carried, test_audit())
                .await
                .unwrap(),
            Applied::Stale,
            "{level:?}"
        );
        assert_eq!(backend.export_platform_cas().await.unwrap(), before);
        let newer = set(2, vec![ca(2, Active, None)]);
        assert!(
            matches!(
                backend.apply_platform_cas(&newer, test_audit()).await,
                Err(PlatformCaError::Storage(sid_core::Error::Maintenance(_)))
            ),
            "{level:?}"
        );
        assert_eq!(backend.export_platform_cas().await.unwrap(), before);
    }
}
