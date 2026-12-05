use super::*;

/// Every level survives its stored tag, and no other tag reads as a level:
/// a corrupt row is refused instead of read as OFF.
#[test]
fn levels_round_trip_their_tags() {
    for level in [
        MaintenanceLevel::Off,
        MaintenanceLevel::Backup,
        MaintenanceLevel::Full,
    ] {
        assert_eq!(MaintenanceLevel::from_tag(level.tag()), Some(level));
    }
    assert_eq!(MaintenanceLevel::from_tag(3), None);
    assert_eq!(MaintenanceLevel::from_tag(-1), None);
}

/// A change commits only at OFF; sign-in writes, issued-credential use and
/// the control commit at every level.
#[test]
fn only_a_change_is_barred() {
    for level in [MaintenanceLevel::Backup, MaintenanceLevel::Full] {
        assert!(!MutationPurpose::Change.commits_at(level));
        assert!(MutationPurpose::SignIn.commits_at(level));
        assert!(MutationPurpose::IssuedCredential.commits_at(level));
        assert!(MutationPurpose::Control.commits_at(level));
    }
    assert!(MutationPurpose::Change.commits_at(MaintenanceLevel::Off));
}

/// A mutation that names no purpose is a change: the barrier fails closed.
#[test]
fn the_default_purpose_is_a_change() {
    assert_eq!(MutationPurpose::default(), MutationPurpose::Change);
    assert_eq!(MaintenanceState::INITIAL.level, MaintenanceLevel::Off);
    assert_eq!(MaintenanceState::INITIAL.revision, 0);
}
