// SPDX-License-Identifier: AGPL-3.0-only
//! The harness of the storage conformance scenarios: what reaches past the
//! trait to an engine, or runs a capability suite on this crate's backends.
//! The scenarios themselves are `sid_plugin::conformance::backend`.

pub use sid_plugin::conformance::backend::*;

/// The installation's own account page at `path`.
#[allow(dead_code)]
pub fn own_page(path: &str) -> sid_core::models::BoundPage {
    let page = format!("https://sid.example.com/account/{path}");
    sid_core::models::BoundPage::own(page.parse().unwrap())
}

pub mod credential_conformance;
pub mod grant_conformance;
pub mod issuer_conformance;
pub mod password_history;
pub mod principal_conformance;
pub mod registry_conformance;
pub mod sign_in_history_conformance;
