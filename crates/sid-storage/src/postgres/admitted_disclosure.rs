// SPDX-License-Identifier: AGPL-3.0-only
//! The disclosure kept for an admitted outside identity, for the PostgreSQL
//! backend: one row per reference account, replaced only in place of the
//! one its writer read.

use sid_core::models::ProfileId;
use sid_core::models::admitted_disclosure::{AdmittedDisclosure, SourceAuthority};
use sid_core::{Error as SidError, Result as SidResult};

use super::PostgresBackend;

type Row = (
    i64,
    bool,
    Vec<u8>,
    i16,
    Vec<u8>,
    Vec<u8>,
    Option<uuid::Uuid>,
    Option<Vec<u8>>,
);

fn corrupt(what: &str) -> SidError {
    SidError::Storage(format!("stored admitted disclosure: {what}"))
}

/// The kept disclosure of `profile` read on `executor`.
pub(super) async fn kept<'e, E>(
    executor: E,
    profile: ProfileId,
) -> SidResult<Option<AdmittedDisclosure>>
where
    E: sqlx::PgExecutor<'e>,
{
    let row: Option<Row> = sqlx::query_as(
        r#"SELECT revision, complete, root, assurance, "values", decisions, source,
                  source_authority
           FROM admitted_disclosures WHERE profile_id = $1"#,
    )
    .bind(profile.into_uuid())
    .fetch_optional(executor)
    .await
    .map_err(|e| SidError::Storage(format!("read admitted disclosure: {e}")))?;
    row.map(
        |(revision, complete, root, assurance, values, decisions, source, authority)| {
            Ok(AdmittedDisclosure {
                local_reference: profile,
                revision: u64::try_from(revision).map_err(|_| corrupt("revision"))?,
                complete,
                root: root.try_into().map_err(|_| corrupt("root"))?,
                assurance: u8::try_from(assurance).map_err(|_| corrupt("assurance"))?,
                values: AdmittedDisclosure::values_from_bytes(&values)
                    .ok_or_else(|| corrupt("values"))?,
                decisions: AdmittedDisclosure::decisions_from_bytes(&decisions)
                    .ok_or_else(|| corrupt("decisions"))?,
                source: match (source, authority) {
                    (None, None) => None,
                    (Some(organization), Some(certificate)) => Some(SourceAuthority {
                        organization,
                        certificate: certificate
                            .try_into()
                            .map_err(|_| corrupt("source authority"))?,
                    }),
                    _ => return Err(corrupt("source")),
                },
            })
        },
    )
    .transpose()
}

impl PostgresBackend {
    pub(super) async fn admitted_disclosure_impl(
        &self,
        profile: ProfileId,
    ) -> SidResult<Option<AdmittedDisclosure>> {
        kept(&self.pool, profile).await
    }

    pub(super) async fn set_admitted_disclosure_impl(
        &self,
        disclosure: &AdmittedDisclosure,
        expected: Option<&AdmittedDisclosure>,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        disclosure
            .check()
            .map_err(|e| SidError::Validation(e.to_string()))?;
        let storage = |e: sqlx::Error| SidError::Storage(format!("write admitted disclosure: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage)?;
        // The reference account, held for this write: only a Federated
        // reference keeps a disclosure, and one removed meanwhile keeps none.
        let kind: Option<(String,)> =
            sqlx::query_as("SELECT profile_type FROM profiles WHERE id = $1 FOR UPDATE")
                .bind(disclosure.local_reference.into_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(storage)?;
        if kind.as_ref().map(|(kind,)| kind.as_str()) != Some("federated") {
            return Err(SidError::Validation(
                "an admitted disclosure belongs to a Federated reference".into(),
            ));
        }
        if kept(&mut *tx, disclosure.local_reference).await?.as_ref() != expected {
            return Ok(false);
        }
        sqlx::query(
            r#"INSERT INTO admitted_disclosures
                   (profile_id, revision, complete, root, assurance, "values", decisions,
                    source, source_authority, updated_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
               ON CONFLICT (profile_id) DO UPDATE SET
                   revision = EXCLUDED.revision,
                   complete = EXCLUDED.complete,
                   root = EXCLUDED.root,
                   assurance = EXCLUDED.assurance,
                   "values" = EXCLUDED."values",
                   decisions = EXCLUDED.decisions,
                   source = EXCLUDED.source,
                   source_authority = EXCLUDED.source_authority,
                   updated_at = NOW()"#,
        )
        .bind(disclosure.local_reference.into_uuid())
        .bind(i64::try_from(disclosure.revision).map_err(|_| corrupt("revision"))?)
        .bind(disclosure.complete)
        .bind(disclosure.root.as_slice())
        .bind(i16::from(disclosure.assurance))
        .bind(disclosure.values_bytes())
        .bind(disclosure.decisions_bytes())
        .bind(disclosure.source.map(|source| source.organization))
        .bind(disclosure.source.map(|source| source.certificate.to_vec()))
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
        Self::audit_in_tx(
            &mut tx,
            &format!("profile:{}:admitted_disclosure", disclosure.local_reference),
            ctx,
        )
        .await?;
        tx.commit().await.map_err(storage)?;
        Ok(true)
    }
}
