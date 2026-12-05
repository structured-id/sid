use super::*;
use crate::test_support::key_manager;

// The owner domain a snapshot keys history keys by is the one the history
// evaluator uses, so exported keys are found for their owner.
#[test]
fn the_owner_domain_is_the_evaluators() {
    let (installation, owner) = (OrgId::generate(), ProfileId::generate());
    assert_eq!(
        AuthnSnapshotRules.history_owner_domain(installation, owner),
        crate::password_history::owner_domain(installation.as_bytes(), owner)
    );
}

// A sealed installation key names the key version it is sealed under, read
// without opening it; a value sealed for another context, of another length
// or not sealed at all is refused.
#[tokio::test]
async fn a_sealed_installation_key_names_its_key_version() {
    let keys = key_manager();
    let context = crate::instance_secret::context(InstanceSecret::InstallationDek);
    let sealed = crate::sealed_secret::seal(keys.as_ref(), &context, &[5u8; 32])
        .await
        .unwrap();
    let version = AuthnSnapshotRules
        .installation_dek_key_version(&sealed)
        .unwrap();
    assert_eq!(version, keys.current_key_version());

    let other = crate::sealed_secret::seal(keys.as_ref(), "other context", &[5u8; 32])
        .await
        .unwrap();
    assert!(
        AuthnSnapshotRules
            .installation_dek_key_version(&other)
            .is_err()
    );
    let short = crate::sealed_secret::seal(keys.as_ref(), &context, &[5u8; 16])
        .await
        .unwrap();
    assert!(
        AuthnSnapshotRules
            .installation_dek_key_version(&short)
            .is_err()
    );
    assert!(
        AuthnSnapshotRules
            .installation_dek_key_version(b"plain key")
            .is_err()
    );
}

// A setup sealed under the installation key has its form; one sealed by the
// key manager directly, or a bare value, has not.
#[tokio::test]
async fn a_setup_must_be_sealed_under_the_installation_key() {
    let dek = secrecy::SecretBox::new(Box::new([7u8; 32]));
    let context = crate::instance_secret::context(InstanceSecret::OpaqueServerSetup);
    let sealed = crate::installation_dek::seal(&dek, &context, b"opaque server setup").unwrap();
    assert!(AuthnSnapshotRules.check_opaque_setup(&sealed).is_ok());
    let direct = crate::sealed_secret::seal(key_manager().as_ref(), &context, b"setup")
        .await
        .unwrap();
    assert!(AuthnSnapshotRules.check_opaque_setup(&direct).is_err());
    assert!(
        AuthnSnapshotRules
            .check_opaque_setup(b"plain setup")
            .is_err()
    );
}
