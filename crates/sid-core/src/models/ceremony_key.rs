// SPDX-License-Identifier: AGPL-3.0-only
//! The key a ceremony's state, admission or count is held under.

use std::borrow::Cow;
use std::fmt;

use uuid::Uuid;

/// A key as the value it is: its owner picks the kind from the type it
/// already holds, and a store keeps each kind in its native form. Keys of
/// different kinds are different keys, whatever their bytes.
///
/// `Display` is the key's text for a sealing context, an audit resource or a
/// message, never what a store keeps: a UUID hyphenated, bytes in hex.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum CeremonyKey<'a> {
    Uuid(Uuid),
    /// A digest, a random challenge, or fixed-length parts joined.
    Bytes(Cow<'a, [u8]>),
    /// Text by nature: an external party's state, an address.
    Text(Cow<'a, str>),
}

impl CeremonyKey<'_> {
    /// The same key owning its value.
    pub fn into_owned(self) -> CeremonyKey<'static> {
        match self {
            Self::Uuid(id) => CeremonyKey::Uuid(id),
            Self::Bytes(bytes) => CeremonyKey::Bytes(Cow::Owned(bytes.into_owned())),
            Self::Text(text) => CeremonyKey::Text(Cow::Owned(text.into_owned())),
        }
    }
}

impl fmt::Display for CeremonyKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Uuid(id) => id.fmt(f),
            Self::Bytes(bytes) => bytes.iter().try_for_each(|b| write!(f, "{b:02x}")),
            Self::Text(text) => f.write_str(text),
        }
    }
}

impl From<Uuid> for CeremonyKey<'_> {
    fn from(id: Uuid) -> Self {
        Self::Uuid(id)
    }
}

impl<'a> From<&'a [u8]> for CeremonyKey<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self::Bytes(Cow::Borrowed(bytes))
    }
}

impl From<Vec<u8>> for CeremonyKey<'_> {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Bytes(Cow::Owned(bytes))
    }
}

impl<'a> From<&'a str> for CeremonyKey<'a> {
    fn from(text: &'a str) -> Self {
        Self::Text(Cow::Borrowed(text))
    }
}

impl From<String> for CeremonyKey<'_> {
    fn from(text: String) -> Self {
        Self::Text(Cow::Owned(text))
    }
}

#[cfg(test)]
mod tests;
