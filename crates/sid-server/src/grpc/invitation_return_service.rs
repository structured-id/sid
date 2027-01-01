// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC InvitationReturnService: the holder of a username another
//! installation keeps arrives here from the notice of an invitation, and is
//! sent on to the page the invitation was created for.
//!
//! The address carries the invitation's reference. It is no secret and
//! grants nothing, so this answers nothing about the invitation beyond the
//! page it opens: every reason not to open one is the same page.

use std::sync::Arc;

use sid::action_pages::ActionPages;
use sid_infra::oauth_http;
use sid_plugin::StorageBackend;
use sid_proto::google::api::HttpBody;
use sid_proto::sid::v1::federation::OpenInvitationRequest;
use sid_proto::sid::v1::federation::invitation_return_service_server::InvitationReturnService;
use tonic::{Request, Response, Status};
use tracing::warn;

use super::auth_service::AuthServiceImpl;
use super::convert::wire_id;

/// Opens this installation's delivered invitations.
pub struct InvitationReturnServiceImpl {
    storage: Arc<dyn StorageBackend>,
    pages: Arc<ActionPages>,
    auth: Arc<AuthServiceImpl>,
}

impl InvitationReturnServiceImpl {
    /// The invitations in `storage`, opened at `pages`, below the issuers
    /// `auth` serves.
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        pages: Arc<ActionPages>,
        auth: Arc<AuthServiceImpl>,
    ) -> Self {
        Self {
            storage,
            pages,
            auth,
        }
    }

    /// Where the invitation `message` names is opened now, if anywhere.
    async fn opened(&self, message: &OpenInvitationRequest) -> sid_core::Result<Option<url::Url>> {
        if self
            .auth
            .oauth()
            .routed_issuer(&message.issuer_handle)
            .await?
            .is_none()
        {
            return Ok(None);
        }
        let Ok(id) = wire_id(message.invitation.as_ref(), "invitation") else {
            return Ok(None);
        };
        match self.storage.get_invite(id).await? {
            Some(invite) => self.pages.notice_link(&invite).await,
            None => Ok(None),
        }
    }
}

#[tonic::async_trait]
impl InvitationReturnService for InvitationReturnServiceImpl {
    async fn open_invitation(
        &self,
        request: Request<OpenInvitationRequest>,
    ) -> Result<Response<HttpBody>, Status> {
        Ok(match self.opened(request.get_ref()).await {
            Ok(Some(page)) => oauth_http::redirect(&page),
            Ok(None) => oauth_http::page(404, "This invitation is no longer available"),
            Err(e) => {
                warn!(error = %e, "invitation not opened");
                oauth_http::page(503, "The invitation is temporarily unavailable")
            }
        })
    }
}
