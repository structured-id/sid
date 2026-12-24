// SPDX-License-Identifier: AGPL-3.0-only
//! The disclosure kept for an admitted outside identity, for the SQLite
//! backend: one row per reference account, replaced only in place of the
//! one its writer read.

use sid_core::models::ProfileId;
use sid_core::models::admitted_disclosure::{AdmittedDisclosure, SourceAuthority};
use sid_core::{Error as SidError, Result as SidResult};

use super::SqliteBackend;

type Row = (
    i64,
    i64,
    Vec<u8>,
    i64,
    Vec<u8>,
    Vec<u8>,
    Option<Vec<u8>>,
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
    E: sqlx::SqliteExecutor<'e>,
{
    let row: Option<Row> = sqlx::query_as(
        r#"SELECT revision, complete, root, assurance, "values", decisions, source,
                  source_authority
           FROM admitted_disclosures WHERE profile_id = ?"#,
    )
    .bind(profile.into_uuid().as_bytes().as_slice())
    .fetch_optional(executor)
    .await
    .map_err(|e| SidError::Storage(format!("read admitted disclosure: {e}")))?;
    row.map(
        |(revision, complete, root, assurance, values, decisions, source, authority)| {
            Ok(AdmittedDisclosure {
                local_reference: profile,
                revision: u64::try_from(revision).map_err(|_| corrupt("revision"))?,
                complete: complete != 0,
                root: root.try_into().map_err(|_| corrupt("root"))?,
                assurance: u8::try_from(assurance).map_err(|_| corrupt("assurance"))?,
                values: AdmittedDisclosure::values_from_bytes(&values)
                    .ok_or_else(|| corrupt("values"))?,
                decisions: AdmittedDisclosure::decisions_from_bytes(&decisions)
                    .ok_or_else(|| corrupt("decisions"))?,
                source: match (source, authority) {
                    (None, None) => None,
                    (Some(organization), Some(certificate)) => Some(SourceAuthority {
                        organization: uuid::Uuid::from_slice(&organization)
                            .map_err(|_| corrupt("source"))?,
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

impl SqliteBackend {
    pub(crate) async fn admitted_disclosure_impl(
        &self,
        profile: ProfileId,
    ) -> SidResult<Option<AdmittedDisclosure>> {
        kept(&self.pool, profile).await
    }

    pub(crate) async fn set_admitted_disclosure_impl(
        &self,
        disclosure: &AdmittedDisclosure,
        expected: Option<&AdmittedDisclosure>,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        disclosure
            .check()
            .map_err(|e| SidError::Validation(e.to_string()))?;
        let storage = |e: sqlx::Error| SidError::Storage(format!("write admitted disclosure: {e}"));
        // The write lock is held from here: what is read below is what this
        // write replaces.
        let mut tx = self.begin_write().await?;
        let profile = disclosure.local_reference.into_uuid();
        // Only a Federated reference keeps a disclosure.
        let kind: Option<(String,)> =
            sqlx::query_as("SELECT profile_type FROM profiles WHERE id = ?")
                .bind(profile.as_bytes().as_slice())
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
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
               ON CONFLICT (profile_id) DO UPDATE SET
                   revision = excluded.revision,
                   complete = excluded.complete,
                   root = excluded.root,
                   assurance = excluded.assurance,
                   "values" = excluded."values",
                   decisions = excluded.decisions,
                   source = excluded.source,
                   source_authority = excluded.source_authority,
                   updated_at = excluded.updated_at"#,
        )
        .bind(profile.as_bytes().as_slice())
        .bind(i64::try_from(disclosure.revision).map_err(|_| corrupt("revision"))?)
        .bind(i64::from(disclosure.complete))
        .bind(disclosure.root.as_slice())
        .bind(i64::from(disclosure.assurance))
        .bind(disclosure.values_bytes())
        .bind(disclosure.decisions_bytes())
        .bind(
            disclosure
                .source
                .map(|source| source.organization.as_bytes().to_vec()),
        )
        .bind(disclosure.source.map(|source| source.certificate.to_vec()))
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
        Self::commit_mutation(
            tx,
            &format!("profile:{}:admitted_disclosure", disclosure.local_reference),
            ctx,
        )
        .await?;
        Ok(true)
    }
}
