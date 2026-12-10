// SPDX-License-Identifier: AGPL-3.0-only
//! The report that the installation's administrative Work has its holder
//! (enrollment-policy.md, hosted creator administrator): owed with the Work
//! by its creation step and handed to the host's reporter, which tells the
//! platform that reconciles the holder's association with the Work. A host
//! with no platform owes nothing beyond its installation.

use std::sync::Arc;
use std::time::Duration;

use sid_authn::work_runner::{RetrySchedule, WorkHandler, WorkOutcome};
use sid_core::models::{
    ClaimedWork, NewWork, PrincipalType, ProfileId, WorkId, WorkKind, federated_subject_parts,
};
use sid_plugin::storage::StorageBackend;

/// The work kind of the report.
pub const WORK_HOLDER_REPORT_KIND: &str = "installation.work_holder";

/// The report's identity: one per installation, so however often the step
/// runs it is owed once.
const WORK_HOLDER_REPORT_ID: uuid::Uuid =
    uuid::Uuid::from_u128(0x0193_0000_7a1d_7000_8000_0000_0000_0001);

/// The report owed for `holder`, the holder of the installation's one
/// administrative Work.
pub fn report(holder: ProfileId) -> NewWork {
    let kind = WorkKind::new(WORK_HOLDER_REPORT_KIND).expect("the report kind is valid");
    let mut work = NewWork::new(kind, holder.as_bytes().to_vec());
    work.id = WorkId(WORK_HOLDER_REPORT_ID);
    // A platform that is away leaves the report pending, never failed: a
    // failed report keeps its identity, so no later step could owe it again.
    // A refusal no attempt can cure still ends it at once.
    work.max_attempts = sid_core::models::event::EVENT_RELAY_ATTEMPTS;
    work
}

/// Why a report was not taken.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    /// The platform or the host's own state did not answer; tried again.
    #[error("unavailable: {0}")]
    Unavailable(String),
    /// The report can never be taken as it stands.
    #[error("refused: {0}")]
    Refused(String),
}

/// A subject a trusted issuer issues for the holder: the confirmed
/// association a federated return resolves the holder's account by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedSubject {
    pub issuer: String,
    pub subject: String,
}

/// Tells the host's platform that the account `holder`, known to the
/// issuers that sign it in as `federated`, holds the installation's Work.
/// Taking the same report again is harmless.
#[async_trait::async_trait]
pub trait WorkHolderReporter: Send + Sync + 'static {
    async fn report(
        &self,
        holder: ProfileId,
        federated: &[FederatedSubject],
    ) -> Result<(), ReportError>;
}

/// Hands each owed report to the host's reporter with the holder's
/// federated subjects as they stand when it runs; without a reporter it ends
/// reporting nothing.
pub struct WorkHolderReports {
    kind: WorkKind,
    storage: Arc<dyn StorageBackend>,
    reporter: Option<Arc<dyn WorkHolderReporter>>,
}

impl WorkHolderReports {
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        reporter: Option<Arc<dyn WorkHolderReporter>>,
    ) -> Self {
        Self {
            kind: WorkKind::new(WORK_HOLDER_REPORT_KIND).expect("the report kind is valid"),
            storage,
            reporter,
        }
    }
}

/// Soon after a blip, then hourly while the platform stays away.
const REPORT_RETRIES: RetrySchedule = RetrySchedule::new(&[
    Duration::from_secs(10),
    Duration::from_secs(60),
    Duration::from_secs(300),
    Duration::from_secs(900),
    Duration::from_secs(3600),
]);

#[async_trait::async_trait]
impl WorkHandler for WorkHolderReports {
    fn kind(&self) -> &WorkKind {
        &self.kind
    }

    fn retry_schedule(&self) -> RetrySchedule {
        REPORT_RETRIES
    }

    fn on_dead(&self, _work: &ClaimedWork, _error: &str) -> Option<NewWork> {
        None
    }

    async fn handle(&self, work: &ClaimedWork) -> WorkOutcome {
        let Some(reporter) = &self.reporter else {
            return WorkOutcome::Done(Some("no platform to report to".into()));
        };
        let Ok(holder) = ProfileId::from_slice(&work.payload) else {
            return WorkOutcome::Permanent("the report names no holder".into());
        };
        let principals = match self.storage.get_principals_by_profile(holder).await {
            Ok(principals) => principals,
            Err(e) => return WorkOutcome::Retry(format!("the holder's principals: {e}")),
        };
        let federated: Vec<FederatedSubject> = principals
            .iter()
            .filter(|p| p.principal_type == PrincipalType::FederatedSubject)
            .filter_map(|p| federated_subject_parts(&p.value))
            .map(|(issuer, subject)| FederatedSubject {
                issuer: issuer.to_owned(),
                subject: subject.to_owned(),
            })
            .collect();
        match reporter.report(holder, &federated).await {
            Ok(()) => WorkOutcome::Done(None),
            Err(ReportError::Unavailable(why)) => WorkOutcome::Retry(why),
            Err(ReportError::Refused(why)) => WorkOutcome::Permanent(why),
        }
    }
}

#[cfg(test)]
mod tests;
