// SPDX-License-Identifier: AGPL-3.0-only
//! Secrets of the whole instance that every replica must share, stored sealed.

/// A secret the instance creates once and every replica reads back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InstanceSecret {
    /// Serialized OPAQUE server setup (OPRF seed and server keypair). Every
    /// stored password record depends on it, so it never changes.
    OpaqueServerSetup,
    /// HMAC key signing proof-of-work CAPTCHA challenges. Every replica must
    /// verify a challenge any other replica issued.
    CaptchaKey,
    /// Token that makes its holder the first administrator. Exists only
    /// while the instance has no administrator; claiming it removes it.
    AdminClaim,
    /// The private key of the installation's site in the federation
    /// (PKCS#8). The platform enrolls its public half; the site signs with
    /// it what it states about itself. Every replica signs as the one site.
    FederationSiteKey,
    /// The private key (PKCS#8) of the account pages' web client when the
    /// installation serves them in process. Every replica signs that
    /// client's assertions with it; the client registers its public half.
    AccountClientKey,
    /// The installation's random data-encryption key, wrapped under the
    /// external key-encryption key together with that key's exact version.
    /// Not sealed by the key manager: the key-encryption key protects it, and
    /// rotating that key rewraps the same data key in place.
    InstallationDek,
    /// HMAC key naming a contact address in the limit on the codes mailed
    /// to it: every replica counts one address alike, and no count holds
    /// the address itself.
    ContactLimitKey,
}

impl InstanceSecret {
    /// Stable storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpaqueServerSetup => "opaque_server_setup",
            Self::CaptchaKey => "captcha_key",
            Self::AdminClaim => "admin_claim",
            Self::FederationSiteKey => "federation_site_key",
            Self::AccountClientKey => "account_client_key",
            Self::InstallationDek => "installation_dek",
            Self::ContactLimitKey => "contact_limit_key",
        }
    }
}

impl core::fmt::Display for InstanceSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}
