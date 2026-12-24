// SPDX-License-Identifier: AGPL-3.0-only
//! The disclosure kept for an admitted outside identity, in CoordiNode: one
//! node per reference account, replaced only in place of the one its writer
//! read.

use coordinode_core::graph::types::Value;
use sid_core::models::ProfileId;
use sid_core::models::admitted_disclosure::{AdmittedDisclosure, SourceAuthority};
use sid_core::{Error as SidError, Result as SidResult};

use super::profile::profile_value;
use super::{CoordinodeBackend, Params, get_bool, get_bytes, get_int, hold_first};

fn corrupt(what: &str) -> SidError {
    SidError::Storage(format!("stored admitted disclosure: {what}"))
}

pub(super) const FIELDS: &str = "d.revision AS revision, d.complete AS complete, d.root AS root,
     d.assurance AS assurance, d.values AS values, d.decisions AS decisions,
     d.source AS source, d.source_authority AS source_authority";

/// The kept disclosure of `profile` in `row`.
pub(super) fn kept(row: &super::Row, profile: ProfileId) -> SidResult<AdmittedDisclosure> {
    Ok(AdmittedDisclosure {
        local_reference: profile,
        revision: u64::try_from(get_int(row, "revision")?).map_err(|_| corrupt("revision"))?,
        complete: get_bool(row, "complete")?,
        root: get_bytes(row, "root")?
            .try_into()
            .map_err(|_| corrupt("root"))?,
        assurance: u8::try_from(get_int(row, "assurance")?).map_err(|_| corrupt("assurance"))?,
        values: AdmittedDisclosure::values_from_bytes(&get_bytes(row, "values")?)
            .ok_or_else(|| corrupt("values"))?,
        decisions: AdmittedDisclosure::decisions_from_bytes(&get_bytes(row, "decisions")?)
            .ok_or_else(|| corrupt("decisions"))?,
        // Two empty values stand for a Personal Binding, which has no source.
        source: match (
            get_bytes(row, "source")?,
            get_bytes(row, "source_authority")?,
        ) {
            (organization, certificate) if organization.is_empty() && certificate.is_empty() => {
                None
            }
            (organization, certificate) => Some(SourceAuthority {
                organization: uuid::Uuid::from_slice(&organization)
                    .map_err(|_| corrupt("source"))?,
                certificate: certificate
                    .try_into()
                    .map_err(|_| corrupt("source authority"))?,
            }),
        },
    })
}

/// The values of `disclosure` as a write binds them.
fn values(disclosure: &AdmittedDisclosure) -> SidResult<Params> {
    Ok(Params::default()
        .with("id", profile_value(disclosure.local_reference))
        .with(
            "revision",
            Value::Int(i64::try_from(disclosure.revision).map_err(|_| corrupt("revision"))?),
        )
        .with("complete", Value::Bool(disclosure.complete))
        .with("root", Value::Binary(disclosure.root.to_vec()))
        .with("assurance", Value::Int(i64::from(disclosure.assurance)))
        .with("values", Value::Binary(disclosure.values_bytes()))
        .with("decisions", Value::Binary(disclosure.decisions_bytes()))
        .with(
            "source",
            Value::Binary(
                disclosure
                    .source
                    .map(|source| source.organization.as_bytes().to_vec())
                    .unwrap_or_default(),
            ),
        )
        .with(
            "source_authority",
            Value::Binary(
                disclosure
                    .source
                    .map(|source| source.certificate.to_vec())
                    .unwrap_or_default(),
            ),
        )
        .with("now", super::time(jiff::Timestamp::now())))
}

/// The kept disclosure of `profile`, read in `tx`.
pub(super) fn kept_in(
    tx: &super::Statements<'_>,
    profile: ProfileId,
) -> SidResult<Option<AdmittedDisclosure>> {
    let rows = tx.run(
        &format!("MATCH (d:SidAdmittedDisclosure) WHERE d.profile_id = $id RETURN {FIELDS}"),
        Params::default().with("id", profile_value(profile)),
    )?;
    rows.first().map(|row| kept(row, profile)).transpose()
}

impl CoordinodeBackend {
    pub(super) async fn admitted_disclosure(
        &self,
        profile: ProfileId,
    ) -> SidResult<Option<AdmittedDisclosure>> {
        self.read(move |tx| kept_in(tx, profile)).await
    }

    pub(super) async fn set_admitted_disclosure(
        &self,
        disclosure: &AdmittedDisclosure,
        expected: Option<&AdmittedDisclosure>,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        disclosure
            .check()
            .map_err(|e| SidError::Validation(e.to_string()))?;
        let disclosure = disclosure.clone();
        let expected = expected.cloned();
        let chain = format!("profile:{}:admitted_disclosure", disclosure.local_reference);
        self.transaction(move |tx| {
            // Only a Federated reference keeps a disclosure; claiming it makes
            // a deletion of the reference meanwhile conflict with this write.
            let record = super::profile::get(tx, disclosure.local_reference)?;
            if record.map(|p| p.profile_type) != Some(sid_core::models::ProfileType::Federated) {
                return Err(SidError::Validation(
                    "an admitted disclosure belongs to a Federated reference".into(),
                ));
            }
            super::profile::claim_profile(tx, disclosure.local_reference)?;
            // The kept disclosure, held for the commit: a write committed
            // meanwhile conflicts with this one.
            let rows = tx.run(
                &format!(
                    "MATCH (d:SidAdmittedDisclosure) WHERE d.profile_id = $id
                     RETURN id(d) AS node, {FIELDS}"
                ),
                Params::default().with("id", profile_value(disclosure.local_reference)),
            )?;
            let current = rows
                .first()
                .map(|row| kept(row, disclosure.local_reference))
                .transpose()?;
            if current != expected || (current.is_some() && !hold_first(tx, &rows)?) {
                return Ok(super::Decision::Abandon(false));
            }
            let updated = tx.run(
                "MATCH (d:SidAdmittedDisclosure) WHERE d.profile_id = $id
                 SET d.revision = $revision, d.complete = $complete, d.root = $root,
                     d.assurance = $assurance, d.values = $values, d.decisions = $decisions,
                     d.source = $source, d.source_authority = $source_authority,
                     d.updated_at = $now
                 RETURN d.profile_id AS id",
                values(&disclosure)?,
            )?;
            if updated.is_empty() {
                // A concurrent first write may have created the node since
                // this transaction looked: it then runs again, finds a
                // disclosure it did not expect and writes nothing.
                tx.create_absent(
                    "CREATE (d:SidAdmittedDisclosure {profile_id: $id, revision: $revision,
                         complete: $complete, root: $root, assurance: $assurance,
                         values: $values, decisions: $decisions, source: $source,
                         source_authority: $source_authority, updated_at: $now})",
                    values(&disclosure)?,
                )?;
            }
            super::finalize(tx, &chain, ctx.clone())?;
            Ok(super::Decision::Commit(true))
        })
        .await
    }
}
