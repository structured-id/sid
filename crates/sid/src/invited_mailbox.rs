// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox an invitation was addressed to, kept with the invite for as
//! long as it can be used: a registration by its code is the addressee's only
//! when it registers, and confirms, that very address. It is sealed, since no
//! answer, list or log tells whom an invitation went to.

use sid_authn::email::EmailHandle;
use sid_authn::normalize::normalize_principal;
use sid_authn::sealed_secret::{self, SealedSecretError};
use sid_core::models::{Invite, InviteAddressee, InviteId};
use sid_keys::KeyManager;

fn sealing_context(invite: InviteId) -> String {
    format!("invite.mailbox:{invite}")
}

/// The addressee `invite` is stored with when it is mailed to `mailbox`.
pub(crate) async fn addressee(
    keys: &dyn KeyManager,
    invite: InviteId,
    mailbox: &str,
) -> Result<InviteAddressee, SealedSecretError> {
    sealed_secret::seal(keys, &sealing_context(invite), mailbox.as_bytes())
        .await
        .map(InviteAddressee::Mailbox)
}

/// The mailbox `invite` was addressed to; `None` for any other addressee.
pub(crate) async fn of(
    keys: &dyn KeyManager,
    invite: &Invite,
) -> Result<Option<String>, SealedSecretError> {
    let Some(sealed) = invite
        .addressee
        .as_ref()
        .and_then(InviteAddressee::sealed_mailbox)
    else {
        return Ok(None);
    };
    let opened = sealed_secret::open(keys, &sealing_context(invite.id), sealed).await?;
    core::str::from_utf8(&opened.secret)
        .map(|mailbox| Some(mailbox.to_owned()))
        .map_err(|_| SealedSecretError::NotSealed)
}

/// Whether mail to `mailbox` arrives where mail to `email` does. The whole
/// address is compared, not the resolution key: spellings a sign-in equates
/// (dots, `+tag`) may be different mailboxes at their provider.
pub(crate) fn same(mailbox: &str, email: &EmailHandle) -> bool {
    normalize_principal(mailbox)
        .ok()
        .and_then(|handle| handle.email)
        .is_some_and(|sent| sent.delivery.eq_ignore_ascii_case(&email.delivery))
}
