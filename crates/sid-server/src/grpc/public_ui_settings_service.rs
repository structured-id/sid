// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's public UI settings over gRPC
//! (`sid.v1.ui.PublicUiSettingsService`): answered from the engine's
//! in-memory projection, never from the store. Public: only effective
//! choices, nothing about any account.

use std::pin::Pin;
use std::sync::Arc;

use sid::public_settings::{PasskeyAddresses, PublicSettings};
use sid_infra::authn::ceremony::page_origin;
use sid_proto::sid::v1::ui::PublicUiSettings;
use sid_proto::sid::v1::ui::public_ui_settings_service_server::PublicUiSettingsService;
use tokio_stream::wrappers::WatchStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status};

pub struct PublicUiSettingsServiceImpl {
    settings: Arc<PublicSettings>,
    /// `None` where the installation serves no passkeys.
    passkeys: Option<Arc<PasskeyAddresses>>,
}

impl PublicUiSettingsServiceImpl {
    pub fn new(settings: Arc<PublicSettings>, passkeys: Option<Arc<PasskeyAddresses>>) -> Self {
        Self { settings, passkeys }
    }
}

#[tonic::async_trait]
impl PublicUiSettingsService for PublicUiSettingsServiceImpl {
    /// A browser page reads what holds at its own origin; the origin selects
    /// nothing but that answer, and each ceremony verifies the signed one.
    async fn get_public_ui_settings(
        &self,
        request: Request<()>,
    ) -> Result<Response<PublicUiSettings>, Status> {
        let settings = self.settings.current();
        Ok(Response::new(
            match (&self.passkeys, page_origin(request.metadata())) {
                (Some(passkeys), Some(origin)) => passkeys.for_page(settings, origin),
                _ => settings,
            },
        ))
    }

    type WatchPublicUiSettingsStream =
        Pin<Box<dyn Stream<Item = Result<PublicUiSettings, Status>> + Send>>;

    /// The current projection first, then each newer one; a reader that
    /// falls behind receives the latest. The installation's own choice, for
    /// any page: the contract gives a page's own answer to
    /// `GetPublicUiSettings` alone (`PublicUiSettings.sign_in_methods`).
    async fn watch_public_ui_settings(
        &self,
        _request: Request<()>,
    ) -> Result<Response<Self::WatchPublicUiSettingsStream>, Status> {
        let projections = WatchStream::new(self.settings.subscribe()).map(Ok);
        Ok(Response::new(Box::pin(projections)))
    }
}
