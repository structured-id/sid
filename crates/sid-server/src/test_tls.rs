// SPDX-License-Identifier: AGPL-3.0-only
//! The process's TLS provider for the library's tests.

/// Install the TLS provider the server installs at start, once per test
/// process: tests that need it may share one process.
pub(crate) fn install_provider() {
    static PROVIDER: std::sync::Once = std::sync::Once::new();
    PROVIDER.call_once(|| {
        sid_crypto::tls::aws_lc::provider()
            .install_default()
            .expect("the test process's only TLS provider");
    });
}
