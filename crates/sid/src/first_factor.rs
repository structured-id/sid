// SPDX-License-Identifier: AGPL-3.0-only
//! The first sign-in factor of an account assigned before (a centrally
//! managed installation's administrative account), enrolled by its holder
//! through an enrollment context.
//!
//! The host opens a context for the account it assigned, for the start of
//! the interaction the browser arrived with from the assigning authority,
//! and hands the browser its secret (an HttpOnly cookie with a CSRF token; a
//! native client holds it as a bearer). The context admits nothing until
//! that authority confirms that this browser's operation belongs to the
//! account's holder for that same start: the host then authorizes the
//! context by its operation, the hash of the secret, which may travel in a
//! URL because it proves nothing without the secret. The authorized context admits the
//! account's first password, which its commit spends with the factor, so a
//! context enrolls one factor and the account takes one first factor
//! however attempts race. The store keeps the context under the secret's
//! hash only; it opens no session and grants nothing.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sid_authn::browser_session::{BrowserCsrf, BrowserSecret};
use sid_authn::challenge_store::{ChallengeStore, Versioned};
use sid_authn::opaque_zkpp::ZkppOpaqueServer;
use sid_authn::sign_in_delivery::CeremonyClient;
use sid_core::models::{BrowserCsrfToken, CeremonyKey, ProfileId};
use sid_proto::sid::v1::{
    OpaqueZkppRegistrationFinishRequest, OpaqueZkppRegistrationFinishResponse,
    OpaqueZkppRegistrationStartResponse,
};

use crate::email_registration::{Presented, context_key};
use crate::password_operation::PasswordOperations;
use crate::registration::{ContextFinish, Registration, RegistrationError};

/// How long an opened context admits its account's first factor: the
/// holder's round trip through the assigning authority and the enrollment.
const CONTEXT_TTL: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Why an enrollment step is refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum FirstFactorError {
    /// The context is unknown, expired or spent: the holder starts again.
    #[error("the enrollment context ended")]
    ContextEnded,
    /// The assigning authority has not confirmed the context's operation.
    #[error("the enrollment is not authorized")]
    NotAuthorized,
    /// A browser context's CSRF token is missing or wrong.
    #[error("the enrollment's CSRF token is missing or wrong")]
    CsrfInvalid,
    /// The registration of the factor refused.
    #[error(transparent)]
    Registration(#[from] RegistrationError),
    /// A failure of this installation; its cause is in the log.
    #[error("internal error")]
    Internal,
}

fn internal(operation: &'static str, cause: impl std::fmt::Display) -> FirstFactorError {
    tracing::error!(operation, error = %cause, "internal failure");
    FirstFactorError::Internal
}

/// An enrollment context, as the store holds it.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Context {
    /// The assigned account the context enrolls: the host's, never the
    /// browser's choice.
    account: ProfileId,
    /// The assigning authority's start this context was opened for: only a
    /// confirmation of that same start authorizes it, so a context opened
    /// for one started interaction never completes another.
    start: String,
    /// Whether the assigning authority confirmed the context's operation.
    authorized: bool,
    /// The CSRF token of a browser context; a native context has none.
    csrf: Option<[u8; 32]>,
    /// When the context stops admitting the factor.
    expires_at: jiff::Timestamp,
}

/// An opened context: what the host hands its client.
pub struct Opened {
    /// The context's secret, for its cookie or bearer.
    pub secret: BrowserSecret,
    /// The browser's CSRF token for the later steps; none for a native client.
    pub csrf: Option<String>,
    /// The context's operation, which the assigning authority confirms.
    pub operation: String,
    /// Seconds the context admits the factor.
    pub expires_in: i64,
}

/// Enrollment contexts on one installation.
pub struct FirstFactorEnrollments {
    contexts: ChallengeStore<Context>,
}

impl FirstFactorEnrollments {
    pub fn new(
        ceremonies: Arc<dyn sid_plugin::CeremonyStateStore>,
        keys: Arc<dyn sid_keys::KeyManager>,
    ) -> Self {
        Self {
            contexts: ChallengeStore::new(ceremonies, keys, "first-factor-enrollment", CONTEXT_TTL),
        }
    }

    /// Open a context enrolling the first factor of `account`, which the
    /// host assigned, for `client`, for the assigning authority's `start`
    /// the browser arrived with; it admits nothing until authorized for that
    /// start.
    pub async fn open(
        &self,
        account: ProfileId,
        start: &str,
        client: CeremonyClient,
    ) -> Result<Opened, FirstFactorError> {
        let csrf = match client {
            CeremonyClient::Browser => Some(BrowserCsrf::generate()),
            CeremonyClient::Native => None,
        };
        let secret = BrowserSecret::generate();
        let expires_at = jiff::Timestamp::now()
            .checked_add(
                jiff::SignedDuration::try_from(CONTEXT_TTL)
                    .map_err(|e| internal("enrollment context lifetime", e))?,
            )
            .map_err(|e| internal("enrollment context lifetime", e))?;
        let key = context_key(&secret);
        let stored = self
            .contexts
            .insert_until(
                &key,
                &Context {
                    account,
                    start: start.to_owned(),
                    authorized: false,
                    csrf: csrf.as_ref().map(|token| *token.as_bytes()),
                    expires_at,
                },
                expires_at,
            )
            .await
            .map_err(|e| internal("store an enrollment context", e))?;
        if !stored {
            return Err(internal(
                "store an enrollment context",
                "its lifetime ended before it was stored",
            ));
        }
        Ok(Opened {
            secret,
            csrf: csrf.as_ref().map(BrowserCsrf::encode),
            operation: key.to_string(),
            expires_in: CONTEXT_TTL.as_secs() as i64,
        })
    }

    /// Open a browser context enrolling the first factor of the
    /// installation's own Work `account` for its `holder`, the administrator
    /// whose step created it: this installation assigned the account itself,
    /// so the context is authorized as it opens, for that holder alone.
    pub async fn open_for_holder(
        &self,
        account: ProfileId,
        holder: ProfileId,
    ) -> Result<Opened, FirstFactorError> {
        let start = format!("installation-work:{holder}");
        let opened = self.open(account, &start, CeremonyClient::Browser).await?;
        self.authorize(&opened.operation, account, &start)
            .await?
            .ok_or_else(|| {
                internal(
                    "authorize the Work's enrollment context",
                    "the context just opened is gone",
                )
            })?;
        Ok(opened)
    }

    /// Authorize the context `operation` once the authority that assigned
    /// its account confirmed this operation's holder; `expected` is the
    /// account the authority confirmed and `start` the start it confirmed.
    /// Authorizing an authorized context again changes nothing. The account
    /// `operation` enrolls, or `None` when the context is unknown, expired,
    /// spent, for another account or opened for another start.
    pub async fn authorize(
        &self,
        operation: &str,
        expected: ProfileId,
        start: &str,
    ) -> Result<Option<ProfileId>, FirstFactorError> {
        // An operation is the hex of its context's key; any other text names
        // no context.
        let Ok(key) = hex::decode(operation).map(CeremonyKey::from) else {
            return Ok(None);
        };
        loop {
            let Some(read) = self
                .contexts
                .read_versioned(&key)
                .await
                .map_err(|e| internal("read an enrollment context", e))?
            else {
                return Ok(None);
            };
            if read.value.account != expected || read.value.start != start {
                return Ok(None);
            }
            if read.value.authorized {
                return Ok(Some(read.value.account));
            }
            let mut authorized = read.value.clone();
            authorized.authorized = true;
            match self
                .contexts
                .replace(&key, &read, &authorized, authorized.expires_at)
                .await
                .map_err(|e| internal("authorize an enrollment context", e))?
            {
                Some(_) => return Ok(Some(authorized.account)),
                // Changed or gone meanwhile: read it again.
                None => continue,
            }
        }
    }

    /// The CSRF token of the browser context whose cookie holds `secret`,
    /// for the enrollment page's origin-checked read: only when that context
    /// is the one of `operation`, the page's continuation, and its assigning
    /// authority authorized it. Read without spending it. `None` for another
    /// operation, an unauthorized, spent, expired or native context.
    pub async fn browser_csrf(
        &self,
        secret: &BrowserSecret,
        operation: &str,
    ) -> Result<Option<String>, FirstFactorError> {
        let key = context_key(secret);
        if key.to_string() != operation {
            return Ok(None);
        }
        let Some(read) = self
            .contexts
            .read_versioned(&key)
            .await
            .map_err(|e| internal("read an enrollment context", e))?
        else {
            return Ok(None);
        };
        Ok(match read.value.csrf {
            Some(token) if read.value.authorized => {
                Some(BrowserCsrf::encode(&BrowserCsrfToken::from_bytes(token)))
            }
            _ => None,
        })
    }

    /// The live authorized context `presented` names, checked against how
    /// it was opened: a browser's by its cookie with its CSRF token, a
    /// native client's by its bearer. `None` when it is gone.
    async fn context(
        &self,
        presented: &Presented<'_>,
    ) -> Result<Option<(CeremonyKey<'static>, Versioned<Context>)>, FirstFactorError> {
        let secret = match presented {
            Presented::Cookie { secret, .. } | Presented::Bearer(secret) => secret,
        };
        let key = context_key(secret);
        let Some(read) = self
            .contexts
            .read_versioned(&key)
            .await
            .map_err(|e| internal("read an enrollment context", e))?
        else {
            return Ok(None);
        };
        match (presented, read.value.csrf) {
            (Presented::Cookie { csrf, .. }, Some(token)) => {
                if !BrowserCsrf::matches(csrf.iter().copied(), &BrowserCsrfToken::from_bytes(token))
                {
                    return Err(FirstFactorError::CsrfInvalid);
                }
            }
            (Presented::Bearer(_), None) => {}
            // A context is presented only the way it was delivered.
            _ => return Err(FirstFactorError::ContextEnded),
        }
        if !read.value.authorized {
            return Err(FirstFactorError::NotAuthorized);
        }
        Ok(Some((key, read)))
    }

    /// Start the account's first password with the login `principal`,
    /// admitted by the authorized context `presented`.
    pub async fn password_start(
        &self,
        registration: &Registration,
        operations: &PasswordOperations,
        zkpp: &ZkppOpaqueServer,
        presented: &Presented<'_>,
        principal: &str,
        registration_request: Vec<u8>,
    ) -> Result<OpaqueZkppRegistrationStartResponse, FirstFactorError> {
        let (_, read) = self
            .context(presented)
            .await?
            .ok_or(FirstFactorError::ContextEnded)?;
        Ok(registration
            .start_assigned(
                operations,
                zkpp,
                principal,
                read.value.account,
                registration_request,
            )
            .await?)
    }

    /// Finish the account's first password, spending the context with the
    /// factor. A retry after the context was spent is answered from the
    /// committed finish's record.
    pub async fn password_finish(
        &self,
        registration: &Registration,
        operations: &PasswordOperations,
        zkpp: Arc<ZkppOpaqueServer>,
        presented: &Presented<'_>,
        request: OpaqueZkppRegistrationFinishRequest,
        history_max_age_days: u32,
    ) -> Result<OpaqueZkppRegistrationFinishResponse, FirstFactorError> {
        let admission = match self.context(presented).await? {
            Some((key, read)) => ContextFinish::Enrollment {
                consumption: self.contexts.consumption(&key, &read),
                account: read.value.account,
            },
            None => ContextFinish::Recorded,
        };
        match registration
            // The context admits it whatever the registration switch.
            .finish_in_context(
                operations,
                zkpp,
                request,
                history_max_age_days,
                false,
                admission,
            )
            .await
        {
            Ok(response) => Ok(response),
            Err(RegistrationError::ContextEnded) => Err(FirstFactorError::ContextEnded),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests;
