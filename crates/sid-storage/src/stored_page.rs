// SPDX-License-Identifier: AGPL-3.0-only
//! Application pages and bound pages as every backend stores them: a
//! registration as its JSON, a bound page as its URL, application and the
//! registration of that application it is.

#[cfg(any(
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
use sid_core::models::ApplicationPages;
use sid_core::models::{ApplicationId, BoundPage, PageRegistrationId, RequestedFor};
use sid_core::{Error as SidError, Result as SidResult};
use uuid::Uuid;

/// The page stored at `url`, requested for `application` and under its
/// `registration` when it is its own.
pub(crate) fn bound_page(
    url: &str,
    application: Option<ApplicationId>,
    registration: Option<Uuid>,
) -> SidResult<BoundPage> {
    let requested_for = match (application, registration) {
        (Some(application), registration) => Some(RequestedFor {
            application,
            registration: registration.map(PageRegistrationId),
        }),
        (None, None) => None,
        // Read as the installation's own, it would open to another owner.
        (None, Some(_)) => {
            return Err(SidError::Storage(
                "column page_registration: of no application".into(),
            ));
        }
    };
    Ok(BoundPage {
        url: url
            .parse()
            .map_err(|e| SidError::Storage(format!("column page_url: {e}")))?,
        requested_for,
    })
}

/// [`bound_page`], for a record that may have none.
pub(crate) fn optional_page(
    url: Option<&str>,
    application: Option<ApplicationId>,
    registration: Option<Uuid>,
) -> SidResult<Option<BoundPage>> {
    url.map(|url| bound_page(url, application, registration))
        .transpose()
}

/// The registration `json` stores.
#[cfg(any(
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
pub(crate) fn pages_of(json: Option<String>) -> SidResult<Option<ApplicationPages>> {
    json.map(|json| serde_json::from_str(&json))
        .transpose()
        .map_err(|e| SidError::Storage(format!("column pages: {e}")))
}

/// What `pages` is stored as.
#[cfg(any(
    feature = "storage-sqlite",
    feature = "storage-coordinode",
    feature = "storage-coordinode-network"
))]
pub(crate) fn json_of(pages: Option<&ApplicationPages>) -> SidResult<Option<String>> {
    pages
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| SidError::Storage(format!("application pages: {e}")))
}
