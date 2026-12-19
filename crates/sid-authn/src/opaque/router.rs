// SPDX-License-Identifier: AGPL-3.0-only
//! The OPAQUE router, defined beside the operations it dispatches to; its
//! tests here run it over this crate's providers.

pub use sid_plugin::crypto::OpaqueRouter;

#[cfg(test)]
mod tests;
