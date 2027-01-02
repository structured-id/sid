// SPDX-License-Identifier: AGPL-3.0-only
//! A browser that receives a profile's notifications while nobody is signed
//! in there.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{ProfileId, SessionId};

/// The most browsers one profile's notifications reach: setting one more
/// drops the one set longest ago.
pub const MAX_PUSH_SUBSCRIPTIONS: usize = 20;

/// Names a push endpoint without telling it: the endpoint is the capability
/// to send to that browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PushEndpointDigest([u8; 32]);

impl PushEndpointDigest {
    pub fn of(endpoint: &str) -> Self {
        Self(Sha256::digest(endpoint.as_bytes()).into())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for PushEndpointDigest {
    fn from(digest: [u8; 32]) -> Self {
        Self(digest)
    }
}

/// A browser's subscription as it is kept. One endpoint belongs to one
/// profile: another profile setting it takes it over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushSubscription {
    pub endpoint: PushEndpointDigest,
    pub profile_id: ProfileId,
    /// The session that set it last, whose sign-out or revocation ends it;
    /// the session's expiry does not. `None` for one carried over from
    /// another store, where that session is not.
    pub session_id: Option<SessionId>,
    /// The endpoint and the keys messages are encrypted to, sealed.
    pub sealed: Vec<u8>,
    pub set_at: Timestamp,
}
