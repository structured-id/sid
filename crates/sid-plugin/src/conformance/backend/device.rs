// SPDX-License-Identifier: AGPL-3.0-only
//! Devices: a create never replaces one, a rename touches only the name and
//! never brings back a removed device, and trust changes respect the
//! per-profile limit under concurrency.

use sid_core::Error;
use sid_core::models::{Device, DeviceAssurance, DeviceTrustChange, DeviceType, Profile};
use sid_plugin::storage::StorageBackend;

use super::{create_test_profile, test_audit};

async fn owner(backend: &dyn StorageBackend) -> Profile {
    let profile = create_test_profile("device_owner");
    backend
        .create_profile(&profile, test_audit())
        .await
        .unwrap();
    profile
}

async fn stored_device(backend: &dyn StorageBackend, owner: &Profile) -> Device {
    let mut device = Device::new(owner.id, DeviceType::Mobile);
    device.display_name = Some("phone".into());
    backend.create_device(&device, test_audit()).await.unwrap();
    device
}

/// A create over an existing device is refused and changes nothing.
pub async fn test_create_device_never_replaces(backend: &dyn StorageBackend) {
    let owner = owner(backend).await;
    let device = stored_device(backend, &owner).await;

    let mut again = device.clone();
    again.trusted = true;
    again.assurance = DeviceAssurance::Managed;
    let err = backend
        .create_device(&again, test_audit())
        .await
        .expect_err("a create over an existing device");
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");

    let stored = backend.get_device(device.id).await.unwrap().unwrap();
    assert!(!stored.trusted);
    assert_eq!(stored.assurance, DeviceAssurance::Unknown);
}

/// A rename keeps a trust change made meanwhile, and after the device is
/// removed it applies nothing and the device stays removed.
pub async fn test_rename_device_keeps_trust(backend: &dyn StorageBackend) {
    let owner = owner(backend).await;
    let device = stored_device(backend, &owner).await;
    assert_eq!(
        backend
            .set_device_trust(device.id, true, 10, test_audit())
            .await
            .unwrap(),
        DeviceTrustChange::Changed
    );
    assert_eq!(
        backend
            .set_device_trust(device.id, false, 10, test_audit())
            .await
            .unwrap(),
        DeviceTrustChange::Changed
    );

    assert!(
        backend
            .rename_device(device.id, Some("work phone"), test_audit())
            .await
            .unwrap()
    );
    let stored = backend.get_device(device.id).await.unwrap().unwrap();
    assert_eq!(stored.display_name.as_deref(), Some("work phone"));
    assert!(!stored.trusted, "a rename undid a trust revocation");
    assert_eq!(stored.assurance, DeviceAssurance::Recognized);

    backend
        .delete_device(device.id, &super::test_session_end(), test_audit())
        .await
        .unwrap();
    assert!(
        !backend
            .rename_device(device.id, Some("gone"), test_audit())
            .await
            .unwrap()
    );
    assert!(
        backend.get_device(device.id).await.unwrap().is_none(),
        "a removed device was recreated"
    );
}

/// Removing a device ends the sessions bound to it and the sessions they
/// authenticated, each with what it owes, and leaves the account's other
/// sessions: one from the same browser fingerprint included. A removed lost
/// device stays signed out.
pub async fn test_removing_a_device_ends_its_sessions(backend: &dyn StorageBackend) {
    let owner = owner(backend).await;
    let device = stored_device(backend, &owner).await;
    let mut bound = super::create_test_session(owner.id);
    bound.device = Some(device.id);
    backend.create_session(&bound, test_audit()).await.unwrap();
    // An application session granted from the bound sign-in.
    let mut granted = super::create_test_session(owner.id);
    granted.client_id = Some("device-app".into());
    granted.authenticated_by = Some(bound.id);
    backend
        .create_session(&granted, test_audit())
        .await
        .unwrap();
    // Another device of the same account, signed in from an identical
    // browser: the fingerprint does not bind it to the removed device.
    let mut elsewhere = super::create_test_session(owner.id);
    elsewhere.user_agent_fingerprint = Some(device.id.into_uuid());
    backend
        .create_session(&elsewhere, test_audit())
        .await
        .unwrap();

    let end = super::test_session_end();
    let ended = backend
        .delete_device(device.id, &end, test_audit())
        .await
        .unwrap();

    assert!(
        backend.get_session(bound.id).await.unwrap().is_none(),
        "a session of the removed device is still alive"
    );
    assert!(
        backend.get_session(granted.id).await.unwrap().is_none(),
        "a session the removed device's sign-in authenticated is still alive"
    );
    assert!(backend.get_session(elsewhere.id).await.unwrap().is_some());
    let mut ended_ids: Vec<_> = ended.iter().map(|s| s.id).collect();
    ended_ids.sort();
    let mut expected = vec![bound.id, granted.id];
    expected.sort();
    assert_eq!(ended_ids, expected);
    for session in &ended {
        for owed in end.owed_by(session, &Default::default()) {
            assert!(backend.get_work(owed.id).await.unwrap().is_some());
        }
    }
}

/// Removing a device revokes its key binding in the same transition: the
/// removed device's key no longer counts as an enrolled key. Bug prevented:
/// a live binding of a removed device kept matching sign-ins with its key.
pub async fn test_removing_a_device_revokes_its_key(backend: &dyn StorageBackend) {
    let owner = owner(backend).await;
    let device = stored_device(backend, &owner).await;
    let binding = sid_core::models::DeviceAttestation::new_ce(
        device.id,
        owner.id,
        sid_core::models::DeviceAttestationFormat::None,
        sid_core::models::KeyStorageType::Software,
        r#"{"kty":"OKP","crv":"Ed25519","x":"removed"}"#.into(),
    );
    backend
        .import_device_attestation(&binding, "removed-thumbprint", test_audit())
        .await
        .unwrap();

    backend
        .delete_device(device.id, &super::test_session_end(), test_audit())
        .await
        .unwrap();

    let live: Vec<_> = backend
        .list_device_attestations_by_profile(owner.id)
        .await
        .unwrap()
        .into_iter()
        .filter(|b| b.status != sid_core::models::AttestationStatus::Revoked)
        .collect();
    assert!(live.is_empty(), "{live:?}");
}

/// A session bound to a device that was removed meanwhile is refused, not
/// committed: a sign-in racing the removal cannot leave a live session on a
/// device the owner took away.
pub async fn test_a_session_of_a_removed_device_is_refused(backend: &dyn StorageBackend) {
    let owner = owner(backend).await;
    let device = stored_device(backend, &owner).await;
    backend
        .delete_device(device.id, &super::test_session_end(), test_audit())
        .await
        .unwrap();
    let mut late = super::create_test_session(owner.id);
    late.device = Some(device.id);

    let refused = backend.create_session(&late, test_audit()).await;

    assert!(
        refused.is_err(),
        "a session bound to a removed device committed"
    );
    assert!(backend.get_session(late.id).await.unwrap().is_none());
}

/// A session bound to a device and the device's removal racing each other
/// never leave a live session on the removed device: either the removal
/// ends it, or it is refused. Bug prevented: the session's write read the
/// device without claiming it, so both commits passed and the session
/// outlived its device.
pub async fn test_a_session_racing_its_devices_removal_ends_with_it(backend: &dyn StorageBackend) {
    let owner = owner(backend).await;
    for _ in 0..16 {
        let device = stored_device(backend, &owner).await;
        let mut bound = super::create_test_session(owner.id);
        bound.device = Some(device.id);
        let end = super::test_session_end();
        let (created, removed) = tokio::join!(
            backend.create_session(&bound, test_audit()),
            backend.delete_device(device.id, &end, test_audit()),
        );
        // Either may lose the race and be refused; a refused removal is
        // repeated, and what the removal leaves is what matters.
        if removed.is_err() {
            backend
                .delete_device(device.id, &end, test_audit())
                .await
                .unwrap();
        }
        assert!(
            backend.get_session(bound.id).await.unwrap().is_none(),
            "a session outlived its removed device (its create: {:?})",
            created.map(|_| ())
        );
    }
}

/// Trusting raises assurance to trusted, a repeat changes nothing, and
/// distrusting drops it back to recognized; an unknown device is reported.
pub async fn test_device_trust_changes(backend: &dyn StorageBackend) {
    let owner = owner(backend).await;
    let device = stored_device(backend, &owner).await;

    let set = |trusted| backend.set_device_trust(device.id, trusted, 10, test_audit());
    assert_eq!(set(true).await.unwrap(), DeviceTrustChange::Changed);
    let stored = backend.get_device(device.id).await.unwrap().unwrap();
    assert!(stored.trusted);
    assert_eq!(stored.assurance, DeviceAssurance::Trusted);
    assert_eq!(set(true).await.unwrap(), DeviceTrustChange::Unchanged);
    assert_eq!(set(false).await.unwrap(), DeviceTrustChange::Changed);
    let stored = backend.get_device(device.id).await.unwrap().unwrap();
    assert!(!stored.trusted);
    assert_eq!(stored.assurance, DeviceAssurance::Recognized);

    let unknown = Device::new(owner.id, DeviceType::Desktop);
    assert_eq!(
        backend
            .set_device_trust(unknown.id, true, 10, test_audit())
            .await
            .unwrap(),
        DeviceTrustChange::NotFound
    );
}

/// Concurrent trusts of a profile's devices never exceed its limit.
pub async fn test_device_trust_limit_under_concurrency(backend: &dyn StorageBackend) {
    const LIMIT: usize = 2;
    let owner = owner(backend).await;
    let mut devices = Vec::new();
    for _ in 0..5 {
        devices.push(stored_device(backend, &owner).await);
    }
    let trust = |d: &Device| backend.set_device_trust(d.id, true, LIMIT, test_audit());
    let (a, b, c, d, e) = tokio::join!(
        trust(&devices[0]),
        trust(&devices[1]),
        trust(&devices[2]),
        trust(&devices[3]),
        trust(&devices[4]),
    );
    let outcomes = [a, b, c, d, e].map(Result::unwrap);
    let changed = outcomes
        .iter()
        .filter(|o| **o == DeviceTrustChange::Changed)
        .count();
    assert_eq!(changed, LIMIT, "{outcomes:?}");
    let trusted = backend
        .list_devices_by_profile(owner.id)
        .await
        .unwrap()
        .iter()
        .filter(|d| d.trusted)
        .count();
    assert_eq!(trusted, LIMIT);
}

/// A device is recognized by its fingerprint within its profile only: the
/// same fingerprint under another profile is that profile's device.
pub async fn test_device_by_fingerprint(backend: &dyn StorageBackend) {
    let alice = owner(backend).await;
    let bob = owner(backend).await;
    let fingerprint = format!("fp-{}", uuid::Uuid::now_v7().simple());
    let mut mine = Device::new(alice.id, DeviceType::Desktop);
    mine.fingerprint_hash = Some(fingerprint.clone());
    let mut theirs = Device::new(bob.id, DeviceType::Desktop);
    theirs.fingerprint_hash = Some(fingerprint.clone());
    for d in [&mine, &theirs] {
        backend.create_device(d, test_audit()).await.unwrap();
    }

    let found = backend
        .get_device_by_fingerprint(alice.id, &fingerprint)
        .await
        .unwrap()
        .expect("the device by its fingerprint");
    assert_eq!(found.id, mine.id, "another profile's device was recognized");
    assert_eq!(
        backend
            .get_device_by_fingerprint(bob.id, &fingerprint)
            .await
            .unwrap()
            .unwrap()
            .id,
        theirs.id
    );
    assert!(
        backend
            .get_device_by_fingerprint(alice.id, "unknown")
            .await
            .unwrap()
            .is_none()
    );
}
