// SPDX-License-Identifier: AGPL-3.0-only
//! What every installation sending authentication mail (password reset and
//! sign-in links) decides alike: the link a mail carries and what a failed
//! delivery means for its durable work. Who the mail goes to, its rendering
//! and its transport stay with the sending composition.

use sid_plugin::notification::DeliveryError;

use crate::work_runner::WorkOutcome;

/// The link of session `id` with its `token`, on `page`: the page's own
/// path and query kept, `session` and `token` added and encoded, as the
/// reset and sign-in pages read them (auth/key-recovery.md, phase 1).
pub fn link(page: &url::Url, id: uuid::Uuid, token: &str) -> url::Url {
    let mut link = page.clone();
    link.query_pairs_mut()
        .append_pair("session", &id.to_string())
        .append_pair("token", token);
    link
}

/// What a failed delivery means for the work: a refusal by the server or
/// the mailbox is final, an attempt whose result is unknown is ambiguous and
/// never resent blindly, anything else (no provider configured now
/// included) is tried again while the mail's secret is usable.
pub fn outcome_of(error: DeliveryError) -> WorkOutcome {
    match error {
        DeliveryError::Ambiguous(e) => WorkOutcome::Ambiguous(e),
        e @ (DeliveryError::Rejected(_)
        | DeliveryError::InvalidRecipient(_)
        | DeliveryError::NotReachable) => WorkOutcome::Permanent(e.to_string()),
        e => WorkOutcome::Retry(e.to_string()),
    }
}

#[cfg(test)]
mod tests;
