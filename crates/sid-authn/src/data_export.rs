// SPDX-License-Identifier: AGPL-3.0-only
//! GDPR Art. 20 data export service (CE).
//!
//! Collects profile data into a JSON archive for data portability.
//! The archive format is JSON.

use std::sync::Arc;

use jiff::Timestamp;
use sha2::{Digest, Sha256};
use tracing::info;

use sid_core::Error as SidError;
use sid_core::Result as SidResult;
use sid_core::models::{
    AuditEntry, ExportFormat, ExportJob, ExportStatus, MutationContext, OperationCompletion,
    ProfileId,
};
use sid_plugin::StorageBackend;

/// Data export service — prepares and manages GDPR Art. 20 export packages,
/// each kept with its job in the installation's store.
pub struct DataExportService {
    storage: Arc<dyn StorageBackend>,
}

impl DataExportService {
    pub fn new(storage: Arc<dyn StorageBackend>) -> Self {
        Self { storage }
    }

    /// Prepare a data export for the given profile.
    ///
    /// Collects profile data, identifiers, credentials metadata, sessions,
    /// and metadata into a JSON archive. Returns the export job for tracking.
    /// A keyed command's `completion` of a new job commits with it; of a
    /// ready export reused as is, it is recorded alone, so a retry answers
    /// with that export after it is acknowledged or expires.
    pub async fn prepare_export(
        &self,
        profile_id: ProfileId,
        format: ExportFormat,
        initiated_by: &str,
        completion: impl FnOnce(&ExportJob) -> Option<OperationCompletion>,
    ) -> SidResult<ExportJob> {
        // Check for existing in-progress export.
        if let Some(existing) = self.storage.get_export_job(profile_id).await? {
            match existing.status {
                ExportStatus::Preparing => {
                    return Err(SidError::InvalidState("export already in progress".into()));
                }
                // Re-use existing ready export if not expired.
                ExportStatus::Ready if !existing.is_expired() => {
                    if let Some(completion) = completion(&existing) {
                        let ctx = MutationContext::from(AuditEntry::user(
                            initiated_by,
                            "export.reused",
                            profile_id.to_string(),
                        ))
                        .with_operation(completion);
                        self.storage.record_outcome(ctx).await?;
                    }
                    return Ok(existing);
                }
                // Expired Ready or other statuses — fall through to create new.
                _ => {}
            }
        }

        let mut job = ExportJob::new(profile_id, format);

        // Collect data into JSON.
        let export_data = self.collect_profile_data(profile_id).await?;

        // Serialize to JSON bytes.
        let json_bytes = serde_json::to_vec_pretty(&export_data)
            .map_err(|e| SidError::Internal(format!("JSON serialization failed: {}", e)))?;

        // Compute checksum.
        let mut hasher = Sha256::new();
        hasher.update(&json_bytes);
        let checksum = hex::encode(hasher.finalize());

        let size_bytes = i64::try_from(json_bytes.len())
            .map_err(|_| SidError::Internal("export archive too large".into()))?;
        job.mark_ready(size_bytes, checksum);

        // The job and its archive commit together in the installation's
        // store: every process serves these bytes, and a repeat of the ready
        // export answers with them, never with a rebuild.
        let mut ctx = MutationContext::from(AuditEntry::user(
            initiated_by,
            "export.prepared",
            profile_id.to_string(),
        ));
        if let Some(completion) = completion(&job) {
            ctx = ctx.with_operation(completion);
        }
        self.storage
            .create_export_job(&job, Some(&json_bytes), ctx)
            .await?;

        info!(
            profile_id = %profile_id,
            export_id = %job.id,
            size_bytes = size_bytes,
            "Data export prepared",
        );

        Ok(job)
    }

    /// Get current export status for a profile.
    pub async fn get_export_status(&self, profile_id: ProfileId) -> SidResult<Option<ExportJob>> {
        let job = self.storage.get_export_job(profile_id).await?;

        // Close a passed download window on the fly; only a ready export
        // changes, so a download acknowledged meanwhile stays acknowledged.
        if let Some(mut j) = job {
            if j.status == ExportStatus::Ready
                && j.is_expired()
                && self
                    .storage
                    .expire_export_job(
                        j.id,
                        Timestamp::now(),
                        AuditEntry::system("export.expired", profile_id.to_string()).into(),
                    )
                    .await?
            {
                j.status = ExportStatus::Expired;
            }
            Ok(Some(j))
        } else {
            Ok(None)
        }
    }

    /// Read export archive bytes for streaming download.
    ///
    /// Returns the archive bytes if the export is ready and not expired.
    pub async fn read_export_archive(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<(Vec<u8>, ExportJob)> {
        let job = self
            .storage
            .get_export_job(profile_id)
            .await?
            .ok_or_else(|| SidError::NotFound("no export available".into()))?;

        if job.status != ExportStatus::Ready {
            return Err(SidError::InvalidState(format!(
                "export is not ready (status: {})",
                job.status.as_str()
            )));
        }

        if job.is_expired() {
            return Err(SidError::InvalidState("export has expired".into()));
        }

        // Ended meanwhile (downloaded or expired by another call): its
        // archive went with it.
        let data = self
            .storage
            .get_export_archive(job.id)
            .await?
            .ok_or_else(|| SidError::InvalidState("export is no longer available".into()))?;

        Ok((data, job))
    }

    /// Acknowledge the download of the profile's ready export. An export not
    /// ready, expired or already acknowledged is refused: it was not downloaded.
    pub async fn acknowledge_export(
        &self,
        profile_id: ProfileId,
        initiated_by: &str,
        completion: Option<OperationCompletion>,
    ) -> SidResult<()> {
        let job = self
            .storage
            .get_export_job(profile_id)
            .await?
            .ok_or_else(|| SidError::NotFound("no export available".into()))?;

        let mut ctx = MutationContext::from(AuditEntry::user(
            initiated_by,
            "export.acknowledged",
            profile_id.to_string(),
        ));
        if let Some(completion) = completion {
            ctx = ctx.with_operation(completion);
        }
        let acknowledged = self
            .storage
            .acknowledge_export_job(job.id, Timestamp::now(), ctx)
            .await?;
        if !acknowledged {
            return Err(SidError::InvalidState(
                "export is not ready for download or has expired".into(),
            ));
        }

        info!(
            profile_id = %profile_id,
            export_id = %job.id,
            "Export acknowledged by user",
        );

        Ok(())
    }

    /// Collect all exportable profile data into a serializable structure.
    async fn collect_profile_data(&self, profile_id: ProfileId) -> SidResult<serde_json::Value> {
        use serde_json::json;

        // Profile.
        let profile = self
            .storage
            .get_profile(profile_id)
            .await?
            .ok_or_else(|| SidError::NotFound("profile not found".into()))?;

        // Principals.
        let identifiers = self.storage.get_principals_by_profile(profile_id).await?;

        // Credentials metadata (no secrets).
        let credentials = self
            .storage
            .get_credentials_by_profile(profile_id, None)
            .await?;

        // Sessions (sanitized — no tokens).
        let sessions = self.storage.list_sessions(&profile_id).await?;

        // Metadata.
        let metadata = self.storage.list_profile_metadata(profile_id).await?;

        // PATs (no secret values).
        let pats = self.storage.list_pats_by_profile(profile_id).await?;

        let now = Timestamp::now();

        Ok(json!({
            "export_version": "1.0",
            "exported_at": now.to_string(),
            "profile": {
                "id": profile.id.to_string(),
                "username": profile.username,
                "given_name": profile.given_name,
                "family_name": profile.family_name,
                "middle_name": profile.middle_name,
                "honorific_prefix": profile.honorific_prefix,
                "honorific_suffix": profile.honorific_suffix,
                "formatted_name": profile.formatted_name(),
                "profile_type": format!("{:?}", profile.profile_type),
                "status": profile.status.as_str(),
                "created_at": profile.created_at.to_string(),
            },
            "principals": identifiers.iter().map(|i| json!({
                "type": i.principal_type.as_str(),
                "value": i.value,
                "verified": i.verified,
                "is_primary": i.is_primary,
            })).collect::<Vec<_>>(),
            "credentials": credentials.iter().map(|c| json!({
                "id": c.id.0.to_string(),
                "type": c.credential_type.as_str(),
                "created_at": c.created_at.to_string(),
            })).collect::<Vec<_>>(),
            "sessions": sessions.iter().map(|s| json!({
                "id": s.id.to_string(),
                "created_at": s.created_at.to_string(),
                "expires_at": s.expires_at.to_string(),
                "user_agent": s.user_agent,
            })).collect::<Vec<_>>(),
            "metadata": metadata.iter().map(|m| json!({
                "key": m.key,
                "value": m.value,
            })).collect::<Vec<_>>(),
            "personal_access_tokens": pats.iter().map(|p| json!({
                "id": p.id.to_string(),
                "name": p.name,
                "status": p.status.as_str(),
                "created_at": p.created_at.to_string(),
                "expires_at": p.expires_at.map(|e| e.to_string()),
            })).collect::<Vec<_>>(),
        }))
    }
}

#[cfg(test)]
mod tests;
