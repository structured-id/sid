// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's email provider for the SQLite backend: one JSON
//! document, its credentials as the service sealed them.

use sid_core::models::{EmailProviderConfig, MutationContext, SealedEmailProvider};
use sid_core::{Error as SidError, Result as SidResult};

use super::SqliteBackend;

impl SqliteBackend {
    pub(crate) async fn email_provider_impl(&self) -> SidResult<Option<EmailProviderConfig>> {
        let row: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT settings FROM email_provider_config WHERE scope = 'installation'",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(format!("read the email provider: {e}")))?;
        row.map(|(settings,)| {
            serde_json::from_slice::<SealedEmailProvider>(&settings)
                .map(SealedEmailProvider::into_config)
                .map_err(|e| SidError::Storage(format!("stored email provider: {e}")))
        })
        .transpose()
    }

    pub(crate) async fn set_email_provider_impl(
        &self,
        config: &EmailProviderConfig,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let settings = serde_json::to_vec(&SealedEmailProvider::of(config))
            .map_err(|e| SidError::Internal(format!("encode the email provider: {e}")))?;
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO email_provider_config (scope, settings) VALUES ('installation', ?)
             ON CONFLICT (scope) DO UPDATE SET settings = excluded.settings",
        )
        .bind(settings)
        .execute(&mut *tx)
        .await
        .map_err(|e| SidError::Storage(format!("write the email provider: {e}")))?;
        Self::commit_mutation(tx, "email_provider_config", ctx).await
    }
}
