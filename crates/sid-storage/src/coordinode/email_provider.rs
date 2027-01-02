// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's email provider in CoordiNode: one node holding the JSON
//! document, its credentials as the service sealed them.

use coordinode_core::graph::types::Value;
use sid_core::models::{EmailProviderConfig, MutationContext, SealedEmailProvider};
use sid_core::{Error as SidError, Result as SidResult};

use super::{CoordinodeBackend, Params};

fn scope() -> Params {
    Params::default().with("scope", Value::String("installation".into()))
}

impl CoordinodeBackend {
    pub(super) async fn email_provider(&self) -> SidResult<Option<EmailProviderConfig>> {
        self.read(|tx| {
            let rows = tx.run(
                "MATCH (s:SidEmailProvider) WHERE s.scope = $scope RETURN s.settings AS settings",
                scope(),
            )?;
            rows.first()
                .map(|row| {
                    serde_json::from_slice::<SealedEmailProvider>(&super::get_bytes(
                        row, "settings",
                    )?)
                    .map(SealedEmailProvider::into_config)
                    .map_err(|e| SidError::Storage(format!("stored email provider: {e}")))
                })
                .transpose()
        })
        .await
    }

    pub(super) async fn set_email_provider(
        &self,
        config: &EmailProviderConfig,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let settings = serde_json::to_vec(&SealedEmailProvider::of(config))
            .map_err(|e| SidError::Internal(format!("encode the email provider: {e}")))?;
        self.transaction(move |tx| {
            let values = || scope().with("settings", Value::Binary(settings.clone()));
            let updated = tx.run(
                "MATCH (s:SidEmailProvider) WHERE s.scope = $scope
                 SET s.settings = $settings
                 RETURN s.scope AS scope",
                values(),
            )?;
            if updated.is_empty() {
                // Another first write may have created the node since this
                // transaction looked: it then runs again and replaces it.
                tx.create_absent(
                    "CREATE (s:SidEmailProvider {scope: $scope, settings: $settings})",
                    values(),
                )?;
            }
            super::finalize(tx, "email_provider_config", ctx.clone())?;
            Ok(super::Decision::Commit(()))
        })
        .await
    }
}
