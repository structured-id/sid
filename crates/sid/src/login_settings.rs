// SPDX-License-Identifier: AGPL-3.0-only
//! The login settings of the organization this installation serves, as an
//! administrator reads and changes them: which incoming external identities
//! (Personal Profiles, Corporate Profiles issued by other organizations) the
//! organization admits as the recipient of a federated sign-in. The other
//! settings of the login page are not served by this build: they are absent
//! on a read, and a change naming one is refused with nothing changed.

use std::sync::Arc;

use prost::Message;
use sid_authn::caller::{Caller, CallerError};
use sid_authn::operation::{CommandError, Effect, KeyedCommand, OperationError};
use sid_core::Error as SidError;
use sid_core::models::{
    AdmissionPublication, AdmittedSources, AuditEntry, ComparisonReason, LoginSettings,
    MAX_ADMITTED_SOURCES, MAX_SOURCE_NAME_CHARS, MutationContext, OfflineLimits, OperationContext,
    OrgId, PendingComparison, PlatformAdmissions, SourceNames, StatusPolicy, StatusRequirement,
};
use sid_plugin::storage::StorageBackend;
use sid_proto::keyed::admin::realm_service as keyed;
use sid_proto::sid::v1::admin as wire;
use sid_proto::sid::v1::admin::{LoginSettings as LoginSettingsView, UpdateLoginSettingsRequest};

/// Why a login settings operation was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum LoginSettingsError {
    /// The caller is not admitted.
    #[error(transparent)]
    Caller(#[from] CallerError),
    /// The keyed command conflicts, is refused its period or its outcome is
    /// unknown.
    #[error(transparent)]
    Operation(#[from] OperationError),
    /// The store failed.
    #[error("store: {0}")]
    Store(#[from] SidError),
    /// The change names a setting this build does not serve.
    #[error("{0} is not served by this build")]
    NotServed(&'static str),
    /// A field of the change is not a value its setting takes.
    #[error("{field}: {reason}")]
    InvalidField { field: &'static str, reason: String },
    /// The change was decided on a revision that is no longer the stored
    /// one: another change landed after the caller read the settings.
    #[error("the login settings changed after revision {decided_on} was read")]
    RevisionChanged { decided_on: u64 },
    /// The settings wait for comparison with what the platform last
    /// accepted from the site, and the platform's record was not brought
    /// yet: only the platform confirms what it holds, so nothing is decided
    /// without it.
    #[error("the login settings wait for the platform's record of the site's admissions")]
    ComparisonMissing,
    /// A confirmation was asked while the settings wait for no comparison.
    #[error("the login settings wait for no comparison to confirm")]
    NothingToConfirm,
}

impl From<LoginSettingsError> for Effect<LoginSettingsError> {
    fn from(e: LoginSettingsError) -> Self {
        Self::Refused(e)
    }
}

impl From<CommandError<LoginSettingsError>> for LoginSettingsError {
    fn from(e: CommandError<LoginSettingsError>) -> Self {
        e.refusal()
    }
}

/// The settings as an administrator reads them: the two admissions, the
/// admitted source organizations and the revision, and no value for a
/// setting this build does not serve. A change records this view as its
/// result, all names included, so at its limits it stays within
/// `DEFAULT_RESULT_BYTES`.
fn view(settings: &LoginSettings, held: Option<&[u8]>) -> LoginSettingsView {
    LoginSettingsView {
        allow_personal_profiles: settings.allow_personal_profiles,
        allow_foreign_corporate_profiles: settings.allow_foreign_corporate_profiles,
        admitted_source_organizations: settings
            .admitted_sources
            .as_slice()
            .iter()
            .map(|id| wire::AdmittedSourceOrganization {
                organization: Some(sid_ids_proto::OrgId::from(*id)),
                name: settings.source_names.get(*id).map(str::to_owned),
            })
            .collect(),
        revision: settings.revision,
        status_policy: Some(policy_view(settings.status_policy)),
        comparison: settings
            .pending_comparison
            .as_ref()
            .map(|pending| comparison_view(pending, held)),
        ..LoginSettingsView::default()
    }
}

/// The site certificate held now, which a kept platform record must have
/// been checked against to stand.
async fn held_certificate(storage: &dyn StorageBackend) -> Result<Option<Vec<u8>>, SidError> {
    Ok(storage
        .site_enrollment()
        .await?
        .map(|enrollment| enrollment.certificate))
}

/// Settings waiting for comparison as an administrator reads them, with
/// what the platform accepted at each entry of the site: only a record
/// checked against the certificate `held` now, so one kept for a replaced
/// certificate is shown as no record.
fn comparison_view(pending: &PendingComparison, held: Option<&[u8]>) -> wire::AdmissionComparison {
    let reason = match pending.reason {
        ComparisonReason::Recovered => wire::AdmissionComparisonReason::Recovered,
        ComparisonReason::NotAccepted => wire::AdmissionComparisonReason::NotAccepted,
    };
    wire::AdmissionComparison {
        reason: reason.into(),
        entries: pending
            .platform
            .iter()
            .filter(|record| record.is_for(held))
            .flat_map(PlatformAdmissions::entries)
            .map(|entry| wire::EntryAdmission {
                mount: entry.mount.clone(),
                accepted: entry
                    .accepted
                    .as_ref()
                    .map(|accepted| wire::AcceptedEntryAdmission {
                        revision: accepted.revision,
                        allow_personal_profiles: accepted.allow_personal_profiles,
                        allow_foreign_corporate_profiles: accepted.allow_foreign_corporate_profiles,
                        admitted_source_organizations: accepted
                            .admitted_sources
                            .as_slice()
                            .iter()
                            .map(|id| sid_ids_proto::OrgId::from(*id))
                            .collect(),
                    }),
            })
            .collect(),
    }
}

/// The status policy as an administrator reads it.
fn policy_view(policy: StatusPolicy) -> wire::StatusPolicy {
    let requirement = |requirement: StatusRequirement| wire::StatusRequirement {
        offline: match requirement {
            StatusRequirement::Fresh => None,
            StatusRequirement::Offline(limits) => Some(wire::OfflineStatusLimits {
                missing: limits.missing,
                max_stale_seconds: limits.max_stale,
            }),
        },
    };
    wire::StatusPolicy {
        issuer: Some(requirement(policy.issuer)),
        authorities: Some(requirement(policy.authorities)),
    }
}

/// The field of a change that replaces the status policy.
const POLICY_FIELD: &str = "status_policy";

/// The status policy `req` replaces the stored one with; `None` when it
/// keeps the stored one. A change names both requirements: one left out is
/// not read as the strict one or as the stored one.
fn replacement_policy(
    req: &UpdateLoginSettingsRequest,
) -> Result<Option<StatusPolicy>, LoginSettingsError> {
    let Some(policy) = &req.status_policy else {
        return Ok(None);
    };
    let requirement = |given: &Option<wire::StatusRequirement>, name: &str| {
        let given = given
            .as_ref()
            .ok_or_else(|| LoginSettingsError::InvalidField {
                field: POLICY_FIELD,
                reason: format!("{name} is required"),
            })?;
        Ok::<_, LoginSettingsError>(match &given.offline {
            None => StatusRequirement::Fresh,
            Some(limits) => StatusRequirement::Offline(OfflineLimits {
                missing: limits.missing,
                max_stale: limits.max_stale_seconds,
            }),
        })
    };
    Ok(Some(StatusPolicy {
        issuer: requirement(&policy.issuer, "issuer")?,
        authorities: requirement(&policy.authorities, "authorities")?,
    }))
}

/// The field of a change that replaces the admitted source organizations.
const SOURCES_FIELD: &str = "admitted_source_organizations";

/// The source organizations `req` replaces the stored ones with, and the
/// local names it gives them; `None` when it keeps the stored list.
type Replacement = (AdmittedSources, Vec<(OrgId, Option<String>)>);

/// The complete set of source organizations `req` replaces the stored one
/// with, and the names it gives; `None` when it keeps the stored set. Every
/// entry is validated before anything is read or written: an identical
/// entry repeated counts once, one id given two names is refused.
fn replacement_sources(
    req: &UpdateLoginSettingsRequest,
) -> Result<Option<Replacement>, LoginSettingsError> {
    let Some(replacement) = &req.admitted_source_organizations else {
        return Ok(None);
    };
    let invalid = |reason: String| LoginSettingsError::InvalidField {
        field: SOURCES_FIELD,
        reason,
    };
    // The bound is checked on what was sent, before any id is decoded.
    if replacement.organizations.len() > MAX_ADMITTED_SOURCES {
        return Err(invalid(format!(
            "at most {MAX_ADMITTED_SOURCES} organizations"
        )));
    }
    let mut given = replacement
        .organizations
        .iter()
        .map(|entry| {
            let id = crate::wire::wire_id(entry.organization.as_ref(), SOURCES_FIELD)
                .map_err(|e| invalid(e.reason))?;
            if let Some(name) = &entry.name
                && !SourceNames::valid(name)
            {
                return Err(invalid(format!(
                    "a name is at most {MAX_SOURCE_NAME_CHARS} characters without control \
                     characters"
                )));
            }
            Ok((id, entry.name.clone()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    given.sort_unstable_by_key(|(id, _)| *id);
    if let Some(pair) = given
        .windows(2)
        .find(|pair| pair[0].0 == pair[1].0 && pair[0].1 != pair[1].1)
    {
        return Err(invalid(format!(
            "organization {} is given two names",
            pair[0].0
        )));
    }
    given.dedup();
    let sources = AdmittedSources::try_from(given.iter().map(|(id, _)| *id).collect::<Vec<_>>())
        .map_err(|e| invalid(e.to_string()))?;
    Ok(Some((sources, given)))
}

/// The first setting `req` names that this build does not serve.
fn unserved(req: &UpdateLoginSettingsRequest) -> Option<&'static str> {
    [
        ("self_registration", req.self_registration.is_some()),
        ("forgot_password", req.forgot_password.is_some()),
        ("remember_me", req.remember_me.is_some()),
        ("verify_email", req.verify_email.is_some()),
        ("login_with_email", req.login_with_email.is_some()),
        ("identity_first_login", req.identity_first_login.is_some()),
        ("default_roles", !req.default_roles.is_empty()),
        ("default_groups", !req.default_groups.is_empty()),
        ("required_actions", !req.required_actions.is_empty()),
    ]
    .into_iter()
    .find_map(|(name, named)| named.then_some(name))
}

/// The installation's login settings in force: the stored ones, else the
/// defaults (nothing admitted). The recipient's sign-in decision reads them
/// here.
pub async fn in_force(storage: &dyn StorageBackend) -> Result<LoginSettings, SidError> {
    Ok(storage.login_settings().await?.unwrap_or_default())
}

/// Store `settings` as the installation's first login settings, when none
/// were ever written: whoever creates the installation chooses what it
/// admits from the start. Settings stored before, of any revision, are kept
/// whatever they admit: a repeat completes the creation and never reopens an
/// admission an administrator closed. `true` when this call wrote them.
pub async fn apply_initial(
    storage: &dyn StorageBackend,
    settings: LoginSettings,
    audit: AuditEntry,
) -> Result<bool, SidError> {
    if storage.login_settings().await?.is_some() {
        return Ok(false);
    }
    let initial = LoginSettings {
        revision: 1,
        ..settings
    };
    // A new revision owes the platform the site's statements of it,
    // committed with it, as an administrator's change does.
    let mut ctx = MutationContext::from(audit);
    ctx.work
        .push(AdmissionPublication::Settings(initial.revision).work());
    let written = storage.set_login_settings(&initial, None, ctx).await?;
    if written {
        tracing::info!(revision = initial.revision, "Initial login settings stored");
    }
    Ok(written)
}

/// The login settings of one installation.
pub struct LoginSettingsAdmin {
    storage: Arc<dyn StorageBackend>,
}

impl LoginSettingsAdmin {
    pub fn new(storage: Arc<dyn StorageBackend>) -> Self {
        Self { storage }
    }

    /// The settings in force, for an administrator.
    pub async fn settings(&self, caller: &Caller) -> Result<LoginSettingsView, LoginSettingsError> {
        caller.require_admin()?;
        let settings = in_force(self.storage.as_ref()).await?;
        let held = held_certificate(self.storage.as_ref()).await?;
        Ok(view(&settings, held.as_deref()))
    }

    /// Change the settings `req` names and keep the others as stored; the
    /// admitted source organizations are replaced whole when named. The
    /// change applies only over the revision it names: decided on settings
    /// another change has since replaced, it is refused with nothing changed,
    /// so it never restores what that change removed. Every change of what
    /// is admitted is the next revision; a change of local names alone keeps
    /// the revision and its publication. A retry of a completed change answers
    /// with the settings that change left and never writes them over a
    /// later change.
    pub async fn update(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: UpdateLoginSettingsRequest,
    ) -> Result<LoginSettingsView, LoginSettingsError> {
        caller.require_admin()?;
        if let Some(setting) = unserved(&req) {
            return Err(LoginSettingsError::NotServed(setting));
        }
        let sources = replacement_sources(&req)?;
        let policy = replacement_policy(&req)?;
        let command = KeyedCommand::by_profile::<keyed::UpdateLoginSettings>(
            caller.profile_id,
            operation,
            &req,
        );
        command
            .execute(&*self.storage, || async {
                let decided_on = req.expected_revision;
                let stale = || LoginSettingsError::RevisionChanged { decided_on };
                let stored = self.storage.login_settings().await?;
                let held = stored.clone().unwrap_or_default();
                let certificate = held_certificate(self.storage.as_ref()).await?;
                if held.revision != decided_on {
                    return Err(stale().into());
                }
                let (admitted_sources, source_names) = match &sources {
                    Some((admitted, given)) => {
                        let names = held.source_names.after(admitted, given).map_err(|e| {
                            LoginSettingsError::InvalidField {
                                field: SOURCES_FIELD,
                                reason: e.to_string(),
                            }
                        })?;
                        (admitted.clone(), names)
                    }
                    None => (held.admitted_sources.clone(), held.source_names.clone()),
                };
                let mut changed = LoginSettings {
                    allow_personal_profiles: req
                        .allow_personal_profiles
                        .unwrap_or(held.allow_personal_profiles),
                    allow_foreign_corporate_profiles: req
                        .allow_foreign_corporate_profiles
                        .unwrap_or(held.allow_foreign_corporate_profiles),
                    admitted_sources,
                    status_policy: policy.unwrap_or(held.status_policy),
                    revision: held.revision,
                    source_names,
                    pending_comparison: held.pending_comparison.clone(),
                };
                // The revision numbers the changes of what is admitted: a
                // command that leaves admission as it was, renaming at most,
                // keeps the revision, so one revision never names two
                // different admissions and a rename owes no publication. It
                // counts landed changes, far below the type's end.
                if !changed.same_admission(&held) {
                    changed.revision += 1;
                }
                // Settings waiting for comparison end it only by the
                // administrator's explicit confirmation: any other change
                // keeps them waiting and states nothing. Confirmed, their
                // revision is the one the platform's record gives what they
                // admit, and they are stated again under the site's current
                // key even at a revision the platform already holds.
                let confirmed = if req.confirm_comparison {
                    let pending = held
                        .pending_comparison
                        .as_ref()
                        .ok_or(LoginSettingsError::NothingToConfirm)?;
                    // A record kept for a certificate replaced since is no
                    // record of this site: it cannot be confirmed.
                    let platform = pending
                        .platform
                        .as_ref()
                        .filter(|record| record.is_for(certificate.as_deref()))
                        .ok_or(LoginSettingsError::ComparisonMissing)?;
                    changed.revision = platform.confirmed_revision(&changed);
                    changed.pending_comparison = None;
                    true
                } else {
                    false
                };
                let response = view(&changed, certificate.as_deref());
                let mut audit = MutationContext::from(AuditEntry::admin(
                    caller.profile_id.to_string(),
                    "login_settings.update",
                    "login_settings",
                ))
                .with_operation(command.completion(response.encode_to_vec()));
                // A new revision owes the platform the site's statements of
                // it, committed with it: a lost delivery is retried, and the
                // settings are enforced here meanwhile.
                if confirmed {
                    audit.work.push(AdmissionPublication::Confirmation.work());
                } else if changed.pending_comparison.is_none() && changed.revision != held.revision
                {
                    audit
                        .work
                        .push(AdmissionPublication::Settings(changed.revision).work());
                }
                // Written only over the settings read at the decided revision:
                // a change landing in between makes this one stale as well.
                // A confirmation also commits only while its record's
                // certificate is held, checked by the store with the write:
                // a certificate held since makes it stale, and the reread
                // finds the record dropped.
                if !self
                    .storage
                    .set_login_settings(&changed, stored.as_ref(), audit)
                    .await?
                {
                    return Err(stale().into());
                }
                tracing::info!(
                    allow_personal_profiles = changed.allow_personal_profiles,
                    allow_foreign_corporate_profiles = changed.allow_foreign_corporate_profiles,
                    admitted_sources = changed.admitted_sources.as_slice().len(),
                    revision = changed.revision,
                    "login settings updated"
                );
                Ok(response)
            })
            .await
            .map_err(CommandError::<LoginSettingsError>::refusal)
    }
}

#[cfg(test)]
mod tests;
