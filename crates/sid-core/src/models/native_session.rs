// SPDX-License-Identifier: AGPL-3.0-only
//! Native session refresh: each generation of a native session's refresh
//! credentials is bound to the application instance's key. Any credential of
//! the current generation, with a fresh proof by that key, rotates the
//! generation once; a retry of the same exchange within the redelivery
//! window receives the committed successor again, and nothing branches.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{AuthorizationCode, ProfileId, RefreshToken, SessionId};

/// The most refresh credentials one generation may hold.
pub const NATIVE_GENERATION_SIZE_MAX: u32 = 16;

/// Bytes of a logical exchange reference.
pub const NATIVE_EXCHANGE_LEN: usize = 16;

/// The logical refresh exchange a client names and keeps across its retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NativeExchange([u8; NATIVE_EXCHANGE_LEN]);

impl NativeExchange {
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        <[u8; NATIVE_EXCHANGE_LEN]>::try_from(bytes).ok().map(Self)
    }

    pub fn as_bytes(&self) -> &[u8; NATIVE_EXCHANGE_LEN] {
        &self.0
    }
}

/// One generation of a native session's refresh credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeGeneration {
    pub id: Uuid,
    pub session_id: SessionId,
    /// RFC 7638 thumbprint of the application key every proof is signed by.
    pub key_jkt: String,
    /// SHA-256 of each credential, never the credential itself.
    pub credential_hashes: Vec<Vec<u8>>,
    pub expires_at: Timestamp,
    pub created_at: Timestamp,
}

/// Where the generation a presented credential belongs to stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeGenerationState {
    /// No refresh has rotated it yet.
    Current,
    /// Rotated by `exchange` into `successor`; `sealed` is the protected
    /// successor result kept for a retry of that exchange until
    /// `redeliver_until`, gone once the successor is used.
    Rotated {
        exchange: NativeExchange,
        successor: Uuid,
        redeliver_until: Timestamp,
        sealed: Option<Vec<u8>>,
    },
}

/// What a rotation by one exchange does to a generation, decided from the
/// generation as its store holds it inside the rotation's transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeRotationDecision {
    /// The generation is current: the store commits the successor and the
    /// sealed result, and the rotation is [`NativeRotationOutcome::Rotated`].
    CommitSuccessor,
    /// The generation rotated already: the store commits nothing and
    /// answers this outcome.
    Answer(NativeRotationOutcome),
}

impl NativeGenerationState {
    /// The decision for a rotation by `exchange` at `now`. Only a retry of
    /// the exchange that rotated the generation, before its redelivery
    /// window ends and while its successor is unused, receives the sealed
    /// result again; another exchange, a passed window or a used successor
    /// finds the credential retired.
    pub fn rotation_by(self, exchange: NativeExchange, now: Timestamp) -> NativeRotationDecision {
        match self {
            Self::Current => NativeRotationDecision::CommitSuccessor,
            Self::Rotated {
                exchange: rotated_by,
                redeliver_until,
                sealed: Some(sealed),
                ..
            } if rotated_by == exchange && now < redeliver_until => {
                NativeRotationDecision::Answer(NativeRotationOutcome::Redeliver(sealed))
            }
            Self::Rotated { .. } => NativeRotationDecision::Answer(NativeRotationOutcome::Retired),
        }
    }
}

/// The generation a presented credential belongs to, as its store keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativePresented {
    pub generation: Uuid,
    pub session_id: SessionId,
    pub key_jkt: String,
    pub expires_at: Timestamp,
    pub state: NativeGenerationState,
}

/// A generation as its store keeps it: its credentials and where it stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredNativeGeneration {
    pub generation: NativeGeneration,
    pub state: NativeGenerationState,
}

/// Every grant a session holds, revoked, used and expired ones included:
/// its refresh tokens, the authorization codes it authorized and its native
/// generations. A move carries them with their session, so a reused token or
/// code is still recognized after it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGrants<O = ProfileId> {
    pub session: SessionId,
    pub refresh_tokens: Vec<RefreshToken<O>>,
    pub authorization_codes: Vec<AuthorizationCode<O>>,
    pub native_generations: Vec<StoredNativeGeneration>,
}

/// One rotation a verified refresh asks its store to commit.
#[derive(Debug, Clone, Copy)]
pub struct NativeRotation<'a> {
    /// The generation the presented credential belongs to.
    pub presented: Uuid,
    pub exchange: NativeExchange,
    pub successor: &'a NativeGeneration,
    /// The successor's credentials, sealed for redelivery.
    pub sealed: &'a [u8],
    pub redeliver_until: Timestamp,
}

/// What committing a rotation found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeRotationOutcome {
    /// The presented generation rotated into the successor.
    Rotated,
    /// It had rotated by this same exchange, inside its redelivery window,
    /// and its successor is unused: the sealed result to deliver again.
    Redeliver(Vec<u8>),
    /// It had rotated otherwise (another exchange, the window passed or the
    /// successor used): a retired credential presented with its key.
    Retired,
    /// The session ended or expired: nothing rotates.
    Ended,
}

#[cfg(test)]
mod tests;
