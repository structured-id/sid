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

// A sealed installation key names what it is sealed under and the key
// version recorded with it, read without opening it; a value sealed for
// another context, of another length or not sealed at all is refused.
#[tokio::test]
async fn a_sealed_installation_key_names_its_custody_and_key_version() {
    use crate::installation_dek::{InstallationDekWrapping, sealing_context};
    let keys = key_manager();
    for wrapping in [
        InstallationDekWrapping::FieldKeys,
        InstallationDekWrapping::ClusterKek,
    ] {
        let context = sealing_context(wrapping);
        let sealed = crate::sealed_secret::seal(keys.as_ref(), &context, &[5u8; 32])
            .await
            .unwrap();
        assert_eq!(
            AuthnSnapshotRules
                .installation_dek_wrapping(&sealed)
                .unwrap(),
            (wrapping, keys.current_key_version())
        );
        let short = crate::sealed_secret::seal(keys.as_ref(), &context, &[5u8; 16])
            .await
            .unwrap();
        assert!(
            AuthnSnapshotRules
                .installation_dek_wrapping(&short)
                .is_err()
        );
    }

    let other = crate::sealed_secret::seal(keys.as_ref(), "other context", &[5u8; 32])
        .await
        .unwrap();
    assert!(
        AuthnSnapshotRules
            .installation_dek_wrapping(&other)
            .is_err()
    );
    assert!(
        AuthnSnapshotRules
            .installation_dek_wrapping(b"plain key")
            .is_err()
    );
}

// A setup sealed under the installation key has its form; one sealed by the
// key manager directly, or a bare value, has not.
#[tokio::test]
async fn a_setup_must_be_sealed_under_the_installation_key() {
    let dek = secrecy::SecretBox::new(Box::new([7u8; 32]));
    let context =
        crate::instance_secret::context(sid_core::models::InstanceSecret::OpaqueServerSetup);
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
