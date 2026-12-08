use super::*;
use sid_core::models::{EXPORT_DOWNLOAD_WINDOW_HOURS, ExportFormat};

#[test]
fn test_export_job_lifecycle() {
    let pid = ProfileId::generate();
    let mut job = ExportJob::new(pid, ExportFormat::Json);

    assert_eq!(job.status, ExportStatus::Preparing);
    assert!(job.size_bytes.is_none());
    assert!(!job.is_expired());

    job.mark_ready(1024, "abc123".to_string());
    assert_eq!(job.status, ExportStatus::Ready);
    assert_eq!(job.size_bytes, Some(1024));
    assert_eq!(job.checksum_sha256.as_deref(), Some("abc123"));
    assert!(job.ready_at.is_some());
    assert!(job.expires_at.is_some());
    assert!(!job.is_expired());

    job.mark_downloaded();
    assert_eq!(job.status, ExportStatus::Downloaded);
}

#[test]
fn test_export_job_expiry() {
    let pid = ProfileId::generate();
    let mut job = ExportJob::new(pid, ExportFormat::Json);
    job.mark_ready(100, "hash".to_string());

    // Not expired immediately.
    assert!(!job.is_expired());

    // Force expire.
    job.expires_at = Some(Timestamp::now() - jiff::SignedDuration::from_hours(1));
    assert!(job.is_expired());
}

#[test]
fn test_export_format_as_str() {
    assert_eq!(ExportFormat::Json.as_str(), "json");
}

#[test]
fn test_export_download_window() {
    assert_eq!(EXPORT_DOWNLOAD_WINDOW_HOURS, 72);
}

#[test]
fn test_export_job_new_has_uuid() {
    let pid = ProfileId::generate();
    let job1 = ExportJob::new(pid, ExportFormat::Json);
    let job2 = ExportJob::new(pid, ExportFormat::Json);
    assert_ne!(job1.id, job2.id);
}
