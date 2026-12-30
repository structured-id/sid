// SPDX-License-Identifier: AGPL-3.0-only
//! The columns the SQL stores keep a ceremony key in: one per kind, exactly
//! one set in a row, each with its own unique index over the namespace.

use sid_core::models::CeremonyKey;
use sid_core::{Error as SidError, Result as SidResult};
use uuid::Uuid;

/// The statement over the column that holds `$key`'s kind, written as its
/// text with `KEY` where the column's name belongs.
macro_rules! keyed {
    ($key:expr, $first:literal $(KEY $rest:literal)+) => {
        match $key {
            sid_core::models::CeremonyKey::Uuid(_) => {
                concat!($first $(, "key_uuid", $rest)+)
            }
            sid_core::models::CeremonyKey::Bytes(_) => {
                concat!($first $(, "key_bytes", $rest)+)
            }
            sid_core::models::CeremonyKey::Text(_) => {
                concat!($first $(, "key_text", $rest)+)
            }
        }
    };
}
pub(crate) use keyed;

/// A key as the parameter of a [`keyed`] statement: encoded as the type of
/// the column that holds its kind.
pub(crate) struct KeyParam<'a>(pub(crate) &'a CeremonyKey<'a>);

#[cfg(feature = "storage-pg")]
impl sqlx::Type<sqlx::Postgres> for KeyParam<'_> {
    /// Never used on its own: [`sqlx::Encode::produces`] names the type of
    /// the value given.
    fn type_info() -> sqlx::postgres::PgTypeInfo {
        <&[u8] as sqlx::Type<sqlx::Postgres>>::type_info()
    }
}

#[cfg(feature = "storage-pg")]
impl<'q> sqlx::Encode<'q, sqlx::Postgres> for KeyParam<'_> {
    fn encode_by_ref(
        &self,
        buf: &mut sqlx::postgres::PgArgumentBuffer,
    ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        match self.0 {
            CeremonyKey::Uuid(id) => {
                <Uuid as sqlx::Encode<'_, sqlx::Postgres>>::encode_by_ref(id, buf)
            }
            CeremonyKey::Bytes(bytes) => {
                <&[u8] as sqlx::Encode<'_, sqlx::Postgres>>::encode_by_ref(&bytes.as_ref(), buf)
            }
            CeremonyKey::Text(text) => {
                <&str as sqlx::Encode<'_, sqlx::Postgres>>::encode_by_ref(&text.as_ref(), buf)
            }
        }
    }

    fn produces(&self) -> Option<sqlx::postgres::PgTypeInfo> {
        use sqlx::{Postgres, Type};
        Some(match self.0 {
            CeremonyKey::Uuid(_) => <Uuid as Type<Postgres>>::type_info(),
            CeremonyKey::Bytes(_) => <&[u8] as Type<Postgres>>::type_info(),
            CeremonyKey::Text(_) => <&str as Type<Postgres>>::type_info(),
        })
    }
}

#[cfg(feature = "storage-sqlite")]
impl sqlx::Type<sqlx::Sqlite> for KeyParam<'_> {
    /// Only described, never checked: SQLite binds the value as it is.
    fn type_info() -> sqlx::sqlite::SqliteTypeInfo {
        <&[u8] as sqlx::Type<sqlx::Sqlite>>::type_info()
    }
}

#[cfg(feature = "storage-sqlite")]
impl<'q> sqlx::Encode<'q, sqlx::Sqlite> for KeyParam<'_> {
    fn encode_by_ref(
        &self,
        buf: &mut <sqlx::Sqlite as sqlx::Database>::ArgumentBuffer,
    ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        match self.0 {
            CeremonyKey::Uuid(id) => {
                <Uuid as sqlx::Encode<'_, sqlx::Sqlite>>::encode_by_ref(id, buf)
            }
            CeremonyKey::Bytes(bytes) => {
                <&[u8] as sqlx::Encode<'_, sqlx::Sqlite>>::encode_by_ref(&bytes.as_ref(), buf)
            }
            CeremonyKey::Text(text) => {
                <&str as sqlx::Encode<'_, sqlx::Sqlite>>::encode_by_ref(&text.as_ref(), buf)
            }
        }
    }
}

/// The key a row's columns hold, of which its check admits exactly one.
pub(crate) type KeyColumns = (Option<Uuid>, Option<Vec<u8>>, Option<String>);

/// The key `columns` hold.
pub(crate) fn key_of(columns: KeyColumns) -> SidResult<CeremonyKey<'static>> {
    match columns {
        (Some(id), None, None) => Ok(id.into()),
        (None, Some(bytes), None) => Ok(bytes.into()),
        (None, None, Some(text)) => Ok(text.into()),
        _ => Err(SidError::Storage(
            "a ceremony record holds no single key".into(),
        )),
    }
}
