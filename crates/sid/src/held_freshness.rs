// SPDX-License-Identifier: AGPL-3.0-only
//! Whether what this installation keeps of an outside identity still stands,
//! asked at that identity's issuer between sign-ins.
//!
//! In plain words: a visitor signed in from another organization, or with
//! their own profile, and allowed this installation to know their name. Later
//! the installation wants to know whether that name is still right. It asks
//! the place the visitor signed in at, naming the copy it keeps, and learns
//! of each field only whether it still stands: never a new value, and nothing
//! of a field it was not given. The visitor is not involved, and nothing kept
//! here changes. To receive a new value the visitor approves it at an
//! ordinary sign-in.
//!
//! The answer describes the copy as of the check. It is not stored: keeping
//! it would let an old answer pass for a recent one.

use std::time::SystemTime;

use sid_core::Error as SidError;
use sid_core::models::consent::ClaimRequest;
use sid_core::models::{EntryConnection, ProfileId, SiteEnrollment};
use sid_fed::claim_freshness::{CopyFreshness, FactFreshness, FreshnessError, FreshnessResult};
use sid_fed::field_attestation::FieldSource;
use sid_fed::held_disclosure::HeldAnswer;
use sid_fed::recipient::{PresentedIdentities, RecipientError};
use sid_plugin::claim_freshness::{
    ClaimFreshnessTransport, FreshnessAnswer, FreshnessCheckError, SignedFreshness,
};
use sid_plugin::storage::StorageBackend;

use crate::federated_admission::{federated_subject, held_answer};
use crate::federation_site::{FederationSite, FederationSiteError};

/// Why nothing is known of the copy's freshness. In every case what is kept
/// stays as it was, neither confirmed nor stale.
#[derive(Debug, thiserror::Error)]
pub enum HeldFreshnessError {
    /// The account holds no answer of an outside identity for this use, or
    /// one whose evidence cannot be read.
    #[error("no answer of an outside identity is held for this use")]
    NothingHeld,
    /// The issuer the identity came through is not connected now.
    #[error("the identity's issuer is not connected")]
    NotConnected,
    /// The issuer that answered is not the source of the fields, and brought
    /// no answer of the source.
    #[error("the answer is not from the source of the fields")]
    NotTheSource,
    /// The question could not be signed.
    #[error(transparent)]
    Site(#[from] FederationSiteError),
    /// The issuer refused the question or did not answer.
    #[error(transparent)]
    Check(#[from] FreshnessCheckError),
    /// The source's signed answer is not accepted.
    #[error("the source's answer is refused: {0}")]
    Source(RecipientError),
    /// The answer is not one to this question about the copy held now.
    #[error(transparent)]
    Answer(#[from] FreshnessError),
    /// The store failed.
    #[error("store: {0}")]
    Store(#[from] SidError),
}

impl HeldFreshnessError {
    /// Whether asking again may be answered: nothing was refused.
    pub fn undecided(&self) -> bool {
        match self {
            Self::Site(e) => e.undecided(),
            Self::Check(FreshnessCheckError::Unavailable(_)) | Self::Store(_) => true,
            Self::Source(e) => e.undecided(),
            // The copy was replaced while the question was out: the one held
            // now can be asked about.
            Self::Answer(e) => matches!(e, FreshnessError::CopyReplaced),
            _ => false,
        }
    }
}

/// What asks: this installation's site, its verification of what others
/// sign, and the way to the issuer.
pub struct HeldFreshness<'a> {
    pub storage: &'a dyn StorageBackend,
    pub site: &'a FederationSite,
    pub identities: &'a dyn PresentedIdentities,
    pub transport: &'a dyn ClaimFreshnessTransport,
}

impl HeldFreshness<'_> {
    /// Whether the answer kept for the outside identity `profile`, as the
    /// use `scope` received it, still stands for `claims`, as of the
    /// result's `checked_at`. An application that needs more recent evidence
    /// compares it with that time, never with when this returned.
    pub async fn check(
        &self,
        profile: ProfileId,
        scope: [u8; 32],
        claims: &[ClaimRequest],
    ) -> Result<FreshnessResult, HeldFreshnessError> {
        let Some((issuer, held)) = self.held(profile, scope).await? else {
            return Err(HeldFreshnessError::NothingHeld);
        };
        let connection = self
            .storage
            .entry_connection_of_issuer(&issuer)
            .await?
            .filter(|connection| connection.enabled)
            .ok_or(HeldFreshnessError::NotConnected)?;
        let address =
            url::Url::parse(&connection.issuer).map_err(|_| HeldFreshnessError::NotConnected)?;
        let asked_at = SystemTime::now();
        let (signed, pending) = self
            .site
            .sign_freshness_request(
                (&connection.issuer, &connection.client_id),
                &held,
                claims,
                asked_at,
            )
            .await?
            .ok_or(HeldFreshnessError::NothingHeld)?;
        let direct = |copy| {
            Ok::<_, HeldFreshnessError>(FreshnessResult {
                source: answering(&connection, &held)?,
                request: pending.digest,
                // The source checked no earlier than this, so the answer
                // never passes for a more recent check than it was.
                checked_at: unix_second(asked_at)?,
                copy,
            })
        };
        let result = match self.transport.check(&address, &signed).await? {
            FreshnessAnswer::Signed(signed) => self.relayed(&signed).await?,
            FreshnessAnswer::NotTheApprovedCopy => direct(CopyFreshness::NotTheApprovedCopy)?,
            FreshnessAnswer::Facts(facts) => direct(CopyFreshness::Facts(
                facts
                    .into_iter()
                    .map(|fact| FactFreshness {
                        name: fact.name,
                        value: fact.value_current,
                        confirmation: fact.confirmation_current,
                    })
                    .collect(),
            ))?,
        };
        // The answer speaks of the copy the question named: read again, one
        // that replaced it meanwhile gets no answer from it.
        let Some((_, held)) = self.held(profile, scope).await? else {
            return Err(FreshnessError::CopyReplaced.into());
        };
        Ok(pending.apply(result, &held)?)
    }

    /// The answer kept for `profile` and `scope`, with the issuer it came
    /// through.
    async fn held(
        &self,
        profile: ProfileId,
        scope: [u8; 32],
    ) -> Result<Option<(String, HeldAnswer)>, SidError> {
        let Some(kept) = self.storage.admitted_disclosure(profile).await? else {
            return Ok(None);
        };
        // A reference record is one issuer's and one subject's.
        let principals = self.storage.get_principals_by_profile(profile).await?;
        Ok(principals
            .iter()
            .find_map(|principal| federated_subject(principal, profile))
            .and_then(|(issuer, binding)| {
                Some((issuer.to_owned(), held_answer(&kept, binding, scope)?))
            }))
    }

    /// The source's answer another installation relayed, accepted as signed
    /// by that source.
    async fn relayed(
        &self,
        signed: &SignedFreshness,
    ) -> Result<FreshnessResult, HeldFreshnessError> {
        let (signer, chain) = signed
            .signer
            .split_first()
            .ok_or(HeldFreshnessError::NotTheSource)?;
        let source_site = signed
            .source_site
            .split_first()
            .map(|(certificate, chain)| SiteEnrollment {
                certificate: certificate.clone(),
                chain: chain.to_vec(),
            });
        let policy = crate::login_settings::in_force(self.storage)
            .await?
            .status_policy;
        self.identities
            .accept_freshness_result(
                &signed.statement,
                (signer, chain),
                source_site.as_ref(),
                &policy,
                SystemTime::now(),
            )
            .await
            .map_err(HeldFreshnessError::Source)
    }
}

/// The source the issuer of `connection` answers as without a signature:
/// only of its own fields. A connection registered for one organization is
/// that organization's installation; one registered for none is the platform,
/// which answers itself for Personal Profiles alone.
fn answering(
    connection: &EntryConnection,
    held: &HeldAnswer,
) -> Result<FieldSource, HeldFreshnessError> {
    let registered = connection.source.map(uuid::Uuid::from);
    if registered != held.source.map(|source| source.organization) {
        return Err(HeldFreshnessError::NotTheSource);
    }
    Ok(registered.map_or(FieldSource::Platform, FieldSource::Organization))
}

fn unix_second(at: SystemTime) -> Result<i64, FreshnessError> {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .ok_or(FreshnessError::Time)
}

#[cfg(test)]
mod tests;
