use super::*;

fn state(level: MaintenanceLevel, revision: u64) -> MaintenanceState {
    MaintenanceState { level, revision }
}

/// BACKUP refuses only changes; FULL keeps only the use of issued
/// credentials; OFF admits everything.
#[test]
fn purposes_are_admitted_by_level() {
    use MaintenancePurpose::*;
    for purpose in [SignIn, Read, Change, IssuedCredential] {
        assert!(purpose.admitted_at(MaintenanceLevel::Off));
    }
    assert!(SignIn.admitted_at(MaintenanceLevel::Backup));
    assert!(Read.admitted_at(MaintenanceLevel::Backup));
    assert!(IssuedCredential.admitted_at(MaintenanceLevel::Backup));
    assert!(!Change.admitted_at(MaintenanceLevel::Backup));
    assert!(IssuedCredential.admitted_at(MaintenanceLevel::Full));
    for purpose in [SignIn, Read, Change] {
        assert!(!purpose.admitted_at(MaintenanceLevel::Full));
    }
}

/// The wire numbers of the purposes, and none for an unknown number.
#[test]
fn purposes_read_from_the_wire() {
    assert_eq!(
        MaintenancePurpose::from_wire(1),
        Some(MaintenancePurpose::SignIn)
    );
    assert_eq!(
        MaintenancePurpose::from_wire(2),
        Some(MaintenancePurpose::Read)
    );
    assert_eq!(
        MaintenancePurpose::from_wire(3),
        Some(MaintenancePurpose::Change)
    );
    assert_eq!(
        MaintenancePurpose::from_wire(4),
        Some(MaintenancePurpose::IssuedCredential)
    );
    assert_eq!(MaintenancePurpose::from_wire(0), None);
    assert_eq!(MaintenancePurpose::from_wire(5), None);
}

/// The purposes of named services are read from the schema, and a served
/// service whose method declares none, or a service the schema lacks, is
/// refused. Bug prevented: a served method admitted under maintenance by a
/// guessed purpose.
#[test]
fn service_purposes_require_every_method_to_declare_one() {
    let pool = DescriptorPool::decode(sid_proto::FILE_DESCRIPTOR_SET).expect("decodes");
    let purposes = service_purposes(&pool, &["sid.v1.account.AccountService"]).expect("declared");
    assert_eq!(
        purposes.get("/sid.v1.account.AccountService/ListConsents"),
        Some(&MaintenancePurpose::Read)
    );
    assert_eq!(
        purposes.get("/sid.v1.account.AccountService/UpdateClaimConsent"),
        Some(&MaintenancePurpose::Change)
    );
    let account = pool
        .get_service_by_name("sid.v1.account.AccountService")
        .expect("declared");
    assert_eq!(purposes.len(), account.methods().len());

    let Err(why) = service_purposes(&pool, &["sid.v1.admin.WebhookService"]) else {
        panic!("a method without a purpose is refused");
    };
    assert!(why.contains("declares no maintenance purpose"), "{why}");
    let Err(why) = service_purposes(&pool, &["sid.v1.absent.Service"]) else {
        panic!("an absent service is refused");
    };
    assert!(why.contains("no service"), "{why}");
}

/// A newer revision replaces the level; an older read never restores the
/// level it saw. Bug prevented: a refresh that read before a transition
/// overwriting the transition's level read after it.
#[test]
fn an_older_read_never_replaces_a_newer_level() {
    let projection = MaintenanceProjection::new(MaintenanceState::INITIAL);
    assert_eq!(projection.level(), MaintenanceLevel::Off);
    projection.apply(state(MaintenanceLevel::Backup, 1));
    assert_eq!(projection.level(), MaintenanceLevel::Backup);
    projection.apply(state(MaintenanceLevel::Full, 2));
    projection.apply(state(MaintenanceLevel::Backup, 1));
    assert_eq!(projection.level(), MaintenanceLevel::Full);
    projection.apply(state(MaintenanceLevel::Off, 3));
    assert_eq!(projection.level(), MaintenanceLevel::Off);
}
