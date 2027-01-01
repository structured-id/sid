// SPDX-License-Identifier: AGPL-3.0-only
//! Pages of a listing: a page token is the offset of the page it opens.

use crate::wire::FieldError;

/// Rows one listing page holds by default, and at most.
const DEFAULT_PAGE_SIZE: u64 = 50;
const MAX_PAGE_SIZE: u64 = 500;

/// The offset a page token names: empty is the first page; any other token
/// is one this engine issued, bounded to i64 (the stores take a BIGINT).
pub(crate) fn page_offset(token: &str) -> Result<u64, FieldError> {
    if token.is_empty() {
        return Ok(0);
    }
    token
        .parse::<i64>()
        .ok()
        .and_then(|o| u64::try_from(o).ok())
        .ok_or_else(|| FieldError {
            field: "page_token",
            reason: "not a token this service issued".into(),
        })
}

/// AIP-158: a page size above the maximum is coerced to it.
pub(crate) fn page_limit(size: u32) -> u64 {
    match u64::from(size) {
        0 => DEFAULT_PAGE_SIZE,
        n => n.min(MAX_PAGE_SIZE),
    }
}

/// The token of the page after `offset`: a full page may have a next one; an
/// offset past BIGINT has none.
pub(crate) fn next_page(offset: u64, limit: u64, returned: usize) -> String {
    offset
        .checked_add(limit)
        .filter(|next| returned as u64 == limit && i64::try_from(*next).is_ok())
        .map(|next| next.to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
