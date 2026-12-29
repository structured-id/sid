use std::sync::Arc;

use sid_core::models::AuditEntry;
use sid_plugin::storage::StorageBackend;

use super::*;
use crate::test_support::{keys, storage, stored_credential, stored_profile};

fn passkeys(storage: Arc<dyn StorageBackend>) -> Passkeys {
    let origin = url::Url::parse("https://sid.example.com").unwrap();
    let webauthn = WebAuthnServer::new("sid.example.com", &origin, storage.clone(), keys())
        .expect("WebAuthn relying party");
    Passkeys::new(Some(Arc::new(webauthn)), storage, keys())
}

/// Only passkeys that may still sign in count: a revoked one, and a
/// credential of another type, are left out.
#[tokio::test]
async fn active_passkeys_leave_out_revoked_and_other_types() {
    let backend = storage().await;
    let storage: Arc<dyn StorageBackend> = backend;
    let alice = stored_profile(storage.as_ref(), "alice").await;
    let kept = stored_credential(storage.as_ref(), alice, CredentialType::WebAuthn).await;
    let revoked = stored_credential(storage.as_ref(), alice, CredentialType::WebAuthn).await;
    stored_credential(storage.as_ref(), alice, CredentialType::Opaque).await;
    storage
        .revoke_credential(revoked.id, AuditEntry::system("test", "revoke").into())
        .await
        .unwrap();
    let ids: Vec<_> = active(storage.as_ref(), alice)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(ids, vec![kept.id]);
}

/// A sign-in started for an unknown account, for an account without
/// passkeys, or with no login at all gets the same request options but for
/// its fresh challenge, so the start tells nothing about which accounts
/// exist or what they enrolled.
#[tokio::test]
async fn sign_in_start_tells_nothing_about_the_account() {
    let backend = storage().await;
    let storage: Arc<dyn StorageBackend> = backend;
    let passkeys = passkeys(storage.clone());
    stored_profile(storage.as_ref(), "alice").await;
    let mut shapes = Vec::new();
    for principal in [Some("nobody"), Some("alice"), None] {
        let started = passkeys
            .authentication_start(WebAuthnAuthenticationStartRequest {
                principal: principal.map(str::to_string),
            })
            .await
            .unwrap_or_else(|e| panic!("start for {principal:?}: {e:?}"));
        let mut options: serde_json::Value = serde_json::from_slice(&started.options).unwrap();
        options["publicKey"]["challenge"].take();
        shapes.push(options);
    }
    assert!(shapes.windows(2).all(|w| w[0] == w[1]), "{shapes:?}");
}

/// Under a backup's maintenance a registration's first write (the account's
/// handle at this RP) commits as a step of signing in, and is refused as a
/// change of the account. Bug prevented: the registration a pending sign-in
/// owes refused at its commit by the backup the guard let it through, or an
/// account's own registration let through it.
#[tokio::test]
async fn a_sign_in_s_registration_commits_under_a_backup_and_a_change_does_not() {
    use sid_core::models::{MaintenanceLevel, MaintenanceTransition};
    let backend = storage().await;
    let storage: Arc<dyn StorageBackend> = backend;
    let passkeys = passkeys(storage.clone());
    let sign_in = crate::test_support::sign_in(storage.clone());
    let changing = stored_profile(storage.as_ref(), "changing").await;
    let signing_in = stored_profile(storage.as_ref(), "signing_in").await;
    let current = storage.maintenance_state().await.unwrap();
    let moved = storage
        .set_maintenance_state(
            MaintenanceLevel::Backup,
            current.revision,
            None,
            AuditEntry::system("test", "maintenance").into(),
        )
        .await
        .unwrap();
    assert!(matches!(moved, MaintenanceTransition::Set(_)));

    let refused = passkeys
        .creation_options(&sign_in, changing, MutationPurpose::Change)
        .await
        .err();
    assert!(
        matches!(&refused, Some(PasskeyError::Store(_))),
        "a change under a backup: {refused:?}"
    );
    let admitted = passkeys
        .creation_options(&sign_in, signing_in, MutationPurpose::SignIn)
        .await
        .err();
    assert!(
        admitted.is_none(),
        "a sign-in step commits under a backup: {admitted:?}"
    );
}

/// Bytes that are no WebAuthn response are refused on their field before
/// any ceremony is looked up or consumed.
#[test]
fn malformed_assertion_is_refused_on_its_field() {
    assert!(matches!(
        Assertion::parse(b"not json"),
        Err(PasskeyError::InvalidField {
            field: "credential",
            ..
        })
    ));
}
