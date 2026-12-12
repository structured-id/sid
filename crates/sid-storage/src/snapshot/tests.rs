use super::*;

#[test]
fn test_snapshot_empty_count() {
    let snapshot = Snapshot::new("test");
    assert_eq!(snapshot.count_entities(), 0);
}

#[test]
fn test_snapshot_metadata_version() {
    let snapshot = Snapshot::new("postgresql");
    assert_eq!(snapshot.metadata.version, FORMAT_VERSION);
    assert_eq!(snapshot.metadata.source_backend, "postgresql");
    assert_eq!(snapshot.metadata.snapshot_id.get_version_num(), 7);
}

// A snapshot written by this build is read back; one of an earlier format,
// whose contents this format does not have (the issuer registry), is
// refused by its version, not by a missing field deep in its body.
#[test]
fn test_only_this_format_is_read() {
    let snapshot = Snapshot::new("sqlite");
    let json = snapshot.to_json().unwrap();
    assert!(Snapshot::parse(&json).is_ok());

    let mut earlier = serde_json::to_value(&snapshot).unwrap();
    earlier["metadata"]["version"] = serde_json::json!(7);
    earlier.as_object_mut().unwrap().remove("oidc_issuers");
    let refused = Snapshot::parse(earlier.to_string().as_bytes()).unwrap_err();
    assert!(matches!(refused, SnapshotError::Format(7)), "{refused}");
}

// A snapshot of the format before organization references (13) does not
// have them: it is refused by its version, never read with an empty list
// it never stated. Bug prevented: the body rejected by a missing field
// under a version this build claims to read.
#[test]
fn test_a_snapshot_before_references_is_refused_by_its_version() {
    let snapshot = Snapshot::new("sqlite");
    let mut earlier = serde_json::to_value(&snapshot).unwrap();
    earlier["metadata"]["version"] = serde_json::json!(13);
    earlier
        .as_object_mut()
        .unwrap()
        .remove("organization_references");
    let refused = Snapshot::parse(earlier.to_string().as_bytes()).unwrap_err();
    assert!(matches!(refused, SnapshotError::Format(13)), "{refused}");
}

// A snapshot of the format before sessions recorded the subject their tokens
// were issued (18) is refused by its version. Its relying-party sessions
// carry no such record, and reading them as this format's would take them
// for sessions that owe no logout.
// Bug prevented: an 18 snapshot imported under an unchanged version lost the
// logout of every session it carried.
#[test]
fn test_a_snapshot_before_issued_subjects_is_refused_by_its_version() {
    let mut session = Session::new(
        sid_core::models::ProfileId::generate(),
        None,
        Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    session.client_id = Some("relying-party".into());
    let mut snapshot = Snapshot::new("sqlite");
    snapshot.sessions.push(session);
    let mut earlier = serde_json::to_value(&snapshot).unwrap();
    earlier["metadata"]["version"] = serde_json::json!(18);
    earlier["sessions"][0]
        .as_object_mut()
        .unwrap()
        .remove("issued");
    let refused = Snapshot::parse(earlier.to_string().as_bytes()).unwrap_err();
    assert!(matches!(refused, SnapshotError::Format(18)), "{refused}");
}

// A snapshot of the format before sessions told a browser's fingerprint from
// a registered device (26, which already clears cancelled closures) is
// refused by its version: its sessions carry the fingerprint under
// `device_id`, and read as this format's they would lose it, changing which
// sign-ins count as from a new device.
#[test]
fn test_a_snapshot_before_session_devices_is_refused_by_its_version() {
    let mut snapshot = Snapshot::new("sqlite");
    snapshot.sessions.push(Session::new(
        sid_core::models::ProfileId::generate(),
        None,
        Timestamp::now() + jiff::SignedDuration::from_hours(1),
    ));
    let mut earlier = serde_json::to_value(&snapshot).unwrap();
    earlier["metadata"]["version"] = serde_json::json!(26);
    let session = earlier["sessions"][0].as_object_mut().unwrap();
    session.remove("user_agent_fingerprint");
    session.remove("device");
    session.insert(
        "device_id".into(),
        serde_json::json!(uuid::Uuid::new_v4().to_string()),
    );
    let refused = Snapshot::parse(earlier.to_string().as_bytes()).unwrap_err();
    assert!(matches!(refused, SnapshotError::Format(26)), "{refused}");
}

// A snapshot of the format before a cancelled closure cleared its grace
// deadline (25) is refused by its version: its cancelled closures look
// pending, and a later revocation would execute one once its old deadline
// passed. Bug prevented: a 25 snapshot imported under an unchanged version,
// erasing an account whose closure had been cancelled.
#[test]
fn test_a_snapshot_before_cancelled_closures_cleared_their_deadline_is_refused() {
    let snapshot = Snapshot::new("sqlite");
    let mut earlier = serde_json::to_value(&snapshot).unwrap();
    earlier["metadata"]["version"] = serde_json::json!(25);
    let refused = Snapshot::parse(earlier.to_string().as_bytes()).unwrap_err();
    assert!(matches!(refused, SnapshotError::Format(25)), "{refused}");
}

// A snapshot of the format before export jobs carried their archive (23)
// holds bare jobs: it is refused by its version as a format this build does
// not read. Bug prevented: an earlier snapshot with an export job passed the
// version check under an unchanged number and failed deep in its body as
// if it were damaged.
#[test]
fn test_a_snapshot_before_export_archives_is_refused_by_its_version() {
    let mut job = ExportJob::new(
        sid_core::models::ProfileId::generate(),
        sid_core::models::ExportFormat::Json,
    );
    job.mark_ready(2, "ab".repeat(32));
    let mut snapshot = Snapshot::new("sqlite");
    snapshot.export_jobs.push(ExportJobSnapshot {
        job: job.clone(),
        archive: Some(b"{}".to_vec()),
    });
    let mut earlier = serde_json::to_value(&snapshot).unwrap();
    earlier["metadata"]["version"] = serde_json::json!(23);
    earlier["export_jobs"][0] = serde_json::to_value(&job).unwrap();
    let refused = Snapshot::parse(earlier.to_string().as_bytes()).unwrap_err();
    assert!(matches!(refused, SnapshotError::Format(23)), "{refused}");
}

// A session exported in a snapshot names its Profile as `profile_id` and is
// read back with the same Profile and session.
#[test]
fn test_session_round_trips_with_its_profile() {
    let profile = sid_core::models::ProfileId::generate();
    let session = Session::new(
        profile,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    let mut snapshot = Snapshot::new("sqlite");
    snapshot.sessions.push(session.clone());

    let json = serde_json::to_value(&snapshot).unwrap();
    assert_eq!(
        json["sessions"][0]["profile_id"],
        serde_json::json!(profile.to_string())
    );
    let read: Snapshot = serde_json::from_value(json).unwrap();
    assert_eq!(read.sessions[0].id, session.id);
    assert_eq!(read.sessions[0].profile_id, profile);
}
