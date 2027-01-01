// SPDX-License-Identifier: AGPL-3.0-only
//! What the link of a mailed invitation proves: that whoever opened it reads
//! the mailbox the invitation went to. The proof exists only in that mail.
//! The link the inviter is answered never carries it, so a shared link
//! confirms no address.
//!
//! It is the address, sealed for its invitation: nothing is stored to issue
//! one, and every proof of an invitation stands for the same confirmation,
//! which the invitation's record allows once.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sid_authn::email::EmailHandle;
use sid_authn::normalize::normalize_principal;
use sid_authn::sealed_secret::{self, SealedSecretError};
use sid_core::models::{Invite, InviteId};
use sid_keys::{KeyManager, KeyManagerError};
use sid_plugin::storage::StorageBackend;
use url::Url;

/// The fragment parameter of a mailed link that carries the proof. A
/// fragment is not sent with a request (RFC 9110 §7.1), so neither the
/// server of the application's page nor its logs receive it.
const PARAMETER: &str = "mailbox";

/// The longest proof read: a longer one is none of ours.
const MAX_LENGTH: usize = 4096;

/// An address confirmed by a mailed invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmedMailbox {
    /// The invitation, which confirms one account's address.
    pub invite: InviteId,
    /// When its proof was accepted.
    pub at: jiff::Timestamp,
}

/// Why a proof could not be judged; a proof that is no proof is no error.
#[derive(Debug, thiserror::Error)]
pub enum ProofError {
    #[error(transparent)]
    Keys(#[from] SealedSecretError),
    #[error(transparent)]
    Store(#[from] sid_core::Error),
}

fn sealing_context(invite: InviteId) -> String {
    format!("invite.mailbox:{invite}")
}

/// `link`, the page `invite` opens, as it is mailed to `mailbox`.
pub async fn mailed_link(
    keys: &dyn KeyManager,
    invite: InviteId,
    mut link: Url,
    mailbox: &str,
) -> Result<Url, SealedSecretError> {
    let sealed = sealed_secret::seal(keys, &sealing_context(invite), mailbox.as_bytes()).await?;
    let mut proof = invite.as_uuid().as_bytes().to_vec();
    proof.extend_from_slice(&sealed);
    link.set_fragment(Some(&format!(
        "{PARAMETER}={}",
        URL_SAFE_NO_PAD.encode(proof)
    )));
    Ok(link)
}

/// The confirmation `proof` gives the address `email` now: the invitation it
/// was mailed with is still usable and confirmed nobody, and it is the one
/// whose code is presented when `invite_code` is. `None` for any other proof.
pub(crate) async fn confirmed(
    storage: &dyn StorageBackend,
    keys: &dyn KeyManager,
    proof: &str,
    email: &EmailHandle,
    invite_code: Option<&str>,
) -> Result<Option<ConfirmedMailbox>, ProofError> {
    let Some((id, sealed)) = parse(proof) else {
        return Ok(None);
    };
    let mailbox = match sealed_secret::open(keys, &sealing_context(id), &sealed).await {
        Ok(opened) => opened.secret,
        Err(
            SealedSecretError::NotSealed
            | SealedSecretError::Malformed(_)
            | SealedSecretError::ContextMismatch
            | SealedSecretError::KeyManager(
                KeyManagerError::ContextMismatch
                | KeyManagerError::Crypto(_)
                | KeyManagerError::Decryption(_)
                | KeyManagerError::KeyNotFound(_),
            ),
        ) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !core::str::from_utf8(&mailbox).is_ok_and(|mailbox| same_mailbox(mailbox, email)) {
        return Ok(None);
    }
    Ok(storage
        .get_invite(id)
        .await?
        .filter(may_confirm)
        .filter(|invite| invite_code.is_none_or(|code| invite.code.eq_ignore_ascii_case(code)))
        .map(|invite| ConfirmedMailbox {
            invite: invite.id,
            at: jiff::Timestamp::now(),
        }))
}

/// Whether `invite` may still confirm an address. The commit of the account
/// asks the same in its own transaction.
pub(crate) fn may_confirm(invite: &Invite) -> bool {
    invite.is_usable() && invite.mailbox_confirmed_at.is_none()
}

fn parse(proof: &str) -> Option<(InviteId, Vec<u8>)> {
    if proof.len() > MAX_LENGTH {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(proof).ok()?;
    let (id, sealed) = bytes.split_at_checked(16)?;
    let id = InviteId::from_uuid(uuid::Uuid::from_slice(id).ok()?).ok()?;
    Some((id, sealed.to_vec()))
}

/// Whether mail to `mailbox` arrives where mail to `email` does. The whole
/// address is compared, not the resolution key: spellings a sign-in equates
/// (dots, `+tag`) may be different mailboxes at their provider.
fn same_mailbox(mailbox: &str, email: &EmailHandle) -> bool {
    normalize_principal(mailbox)
        .ok()
        .and_then(|handle| handle.email)
        .is_some_and(|sent| sent.delivery.eq_ignore_ascii_case(&email.delivery))
}
