// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's site summary, as an administrator reads it: the site's
//! name, the organization the installation serves, what the build is and
//! what the installation holds now. The name is the one setting it changes.

use std::sync::Arc;

use sid_authn::caller::Caller;
use sid_core::Error as SidError;
use sid_core::models::OperationContext;
use sid_plugin::storage::StorageBackend;
use sid_proto::sid::v1::admin as wire;

use crate::web_settings::{WebSettingsAdmin, WebSettingsError};

/// What the composition says of the software and the installation it runs:
/// none of it is stored or changed through the summary.
#[derive(Debug, Clone)]
pub struct SiteBuild {
    /// The version of the server build.
    pub version: String,
    /// The edition of the server build. It describes the software, never
    /// the organization.
    pub edition: String,
    /// The contact of the installation's administrator, when the
    /// installation's configuration names one. Never derived from an
    /// account or a mail sender.
    pub admin_contact: Option<String>,
}

/// Why a site summary operation was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum SiteError {
    /// The settings holding the site's name refused.
    #[error(transparent)]
    Settings(#[from] WebSettingsError),
    /// The store failed.
    #[error("store: {0}")]
    Store(#[from] SidError),
    /// The installation has no organization yet: it was not started.
    #[error("the installation has no organization")]
    NoOrganization,
}

/// The site summary of one installation.
pub struct Site {
    storage: Arc<dyn StorageBackend>,
    settings: Arc<WebSettingsAdmin>,
    build: SiteBuild,
}

impl Site {
    /// The summary of the installation over `storage`, whose name lives in
    /// `settings`.
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        settings: Arc<WebSettingsAdmin>,
        build: SiteBuild,
    ) -> Self {
        Self {
            storage,
            settings,
            build,
        }
    }

    /// The summary, for an administrator.
    pub async fn info(&self, caller: &Caller) -> Result<wire::SiteInfo, SiteError> {
        caller.require_admin().map_err(WebSettingsError::from)?;
        let name = self.settings.site_name().await?;
        self.summary(name).await
    }

    /// Name the site (an empty name removes it) and answer the summary. The
    /// organization, its identifier and its domain are not the site's name
    /// and stay as they are.
    pub async fn rename(
        &self,
        caller: &Caller,
        operation: OperationContext,
        req: wire::UpdateSiteNameRequest,
    ) -> Result<wire::SiteInfo, SiteError> {
        caller.require_admin().map_err(WebSettingsError::from)?;
        let summary = self.summary(None).await?;
        Ok(self
            .settings
            .rename_site(caller, operation, req, summary)
            .await?)
    }

    /// The summary under the site name `name`.
    async fn summary(&self, name: Option<String>) -> Result<wire::SiteInfo, SiteError> {
        let organization = self
            .storage
            .instance_organization()
            .await?
            .ok_or(SiteError::NoOrganization)?;
        let counts = self.storage.site_counts(jiff::Timestamp::now()).await?;
        Ok(wire::SiteInfo {
            site_name: name.unwrap_or_default(),
            version: self.build.version.clone(),
            primary_domain: organization.canonical_domain,
            admin_contact: self.build.admin_contact.clone().unwrap_or_default(),
            stats: Some(wire::SiteStats {
                total_users: counts.profiles,
                active_sessions: counts.sessions,
                applications_count: counts.applications,
                external_users: counts.external_profiles,
            }),
            edition: self.build.edition.clone(),
            organization_id: Some(organization.id.into()),
        })
    }
}
