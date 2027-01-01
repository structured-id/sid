// SPDX-License-Identifier: AGPL-3.0-only
//! An application's own action pages as the management API takes and shows
//! them.

use sid_core::models::{Application, ApplicationPages, PagePurpose};
use sid_proto::sid::v1 as proto;

use super::{ProjectError, Projects, invalid_field};
use crate::action_pages::PageError;

/// The path `pages` names for `purpose`; empty for none.
fn path_of(pages: &proto::ApplicationPages, purpose: PagePurpose) -> &str {
    match purpose {
        PagePurpose::SignIn => &pages.sign_in_path,
        PagePurpose::Registration => &pages.registration_path,
        PagePurpose::PasswordReset => &pages.password_reset_path,
        PagePurpose::Invitation => &pages.invitation_path,
        PagePurpose::MagicLink => &pages.magic_link_path,
        PagePurpose::Return => &pages.return_path,
    }
}

/// `pages` as the management API shows them.
pub(super) fn pages_to_proto(pages: &ApplicationPages) -> proto::ApplicationPages {
    let path = |purpose| pages.path(purpose).unwrap_or_default().to_owned();
    proto::ApplicationPages {
        frontend_url: pages.frontend().to_string(),
        sign_in_path: path(PagePurpose::SignIn),
        registration_path: path(PagePurpose::Registration),
        password_reset_path: path(PagePurpose::PasswordReset),
        invitation_path: path(PagePurpose::Invitation),
        magic_link_path: path(PagePurpose::MagicLink),
        return_path: path(PagePurpose::Return),
    }
}

/// Another organization's federation site runs its own sign-in: no page of
/// it receives what belongs to this installation's accounts.
pub(super) fn site_has_no_pages() -> ProjectError {
    invalid_field(
        "pages",
        "another organization's federation site has no pages here",
    )
}

/// The audit metadata of who operates `app` and the pages it registers.
pub(super) fn audited(app: &Application) -> serde_json::Value {
    let mut metadata = super::operating_authority(app);
    if let (Some(pages), Some(fields)) = (&app.pages, metadata.as_object_mut()) {
        let registered: serde_json::Map<_, _> = PagePurpose::ALL
            .into_iter()
            .filter_map(|purpose| Some((purpose, pages.url(purpose)?)))
            .map(|(purpose, url)| (purpose.name().to_owned(), url.to_string().into()))
            .collect();
        fields.insert("pages".to_owned(), registered.into());
    }
    metadata
}

impl Projects {
    /// The registration `requested` makes in place of `current`; `None` for
    /// an empty message, which registers nothing.
    pub(super) async fn registered_pages(
        &self,
        requested: &proto::ApplicationPages,
        current: Option<&ApplicationPages>,
    ) -> Result<Option<ApplicationPages>, ProjectError> {
        if *requested == proto::ApplicationPages::default() {
            return Ok(None);
        }
        let paths = PagePurpose::ALL
            .into_iter()
            .map(|purpose| (purpose, path_of(requested, purpose).to_owned()))
            .filter(|(_, path)| !path.is_empty());
        let pages = ApplicationPages::register(&requested.frontend_url, paths, current)
            .map_err(|e| invalid_field(e.field, e.reason))?;
        if let Some(action_pages) = &self.action_pages {
            action_pages.check(&pages).await.map_err(|e| match e {
                PageError::InvalidSelection { field, reason } => invalid_field(field, reason),
                PageError::Store(e) => ProjectError::Store(e),
                e => {
                    tracing::error!(error = %e, "application pages not checked");
                    ProjectError::Internal
                }
            })?;
        }
        Ok(Some(pages))
    }
}

#[cfg(test)]
mod tests;
