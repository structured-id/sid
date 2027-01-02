// SPDX-License-Identifier: AGPL-3.0-only
//! The session a sign-in decision admits. The rules decide whose session it
//! is, the authentication it records and what that authentication may
//! become; the owner of the session store decides only what the rules leave
//! to it: the lifetime and scopes of a full session, and the device and
//! User-Agent the sign-in came from. A session is delivered only from one.

use std::net::IpAddr;

use jiff::Timestamp;
use sid_core::models::session::{AuthLevel, Elevation, ExternalSignIn, Session};
use sid_core::models::{ActorFence, InviteId};
use uuid::Uuid;

/// What a decided authentication may become: fixed by the operation the rules
/// judged, never chosen by the caller that delivers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmittedKind {
    /// A full session.
    Full,
    /// The pending context of a sign-in that still owes its second factor;
    /// it completes into a full session only through that factor.
    /// `requires_anomaly_step_up` records that an anomaly rule asked it.
    AwaitingSecondFactor { requires_anomaly_step_up: bool },
    /// The limited continuation a proved mailbox grants: never a full
    /// session, and no factor completes it into one.
    Mailbox,
}

/// The session a sign-in decision admitted for `owner`, under the login
/// policy epoch `fence` its commit is held to. Made only by the rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedSession<O> {
    owner: O,
    kind: AdmittedKind,
    fence: Option<ActorFence>,
    client_ip: Option<IpAddr>,
    assurance: AuthLevel,
    amr: Vec<String>,
    authenticated_at: Timestamp,
    elevation: Option<Elevation>,
    external_sign_in: Option<ExternalSignIn>,
    device: Option<sid_core::models::DeviceId>,
    user_agent_fingerprint: Option<Uuid>,
    user_agent: Option<String>,
    invitation: Option<InviteId>,
}

impl<O: Clone> AdmittedSession<O> {
    /// The decided authentication of `probe` (its owner, address, level,
    /// step-up, methods, time and external sign-in) admitted as `kind`.
    pub(crate) fn decided(
        probe: &Session<O>,
        kind: AdmittedKind,
        fence: Option<ActorFence>,
    ) -> Self {
        Self {
            owner: probe.profile_id.clone(),
            kind,
            fence,
            client_ip: probe.ip_address,
            assurance: probe.assurance_level,
            amr: probe.amr.clone(),
            authenticated_at: probe.authenticated_at,
            elevation: probe.elevation,
            external_sign_in: probe.external_sign_in,
            device: probe.device,
            user_agent_fingerprint: probe.user_agent_fingerprint,
            user_agent: probe.user_agent.clone(),
            invitation: None,
        }
    }

    /// This decided full authentication as the pending context of a sign-in
    /// that owes its second factor (`requires_anomaly_step_up` when an
    /// anomaly rule asked it).
    pub(crate) fn awaiting_second_factor(mut self, requires_anomaly_step_up: bool) -> Self {
        self.kind = AdmittedKind::AwaitingSecondFactor {
            requires_anomaly_step_up,
        };
        self
    }

    /// Whose session it is.
    pub fn owner(&self) -> &O {
        &self.owner
    }

    /// What it may become.
    pub fn kind(&self) -> AdmittedKind {
        self.kind
    }

    /// The login policy epoch its commit is held to.
    pub fn fence(&self) -> Option<ActorFence> {
        self.fence
    }

    /// The address the rules judged the sign-in from.
    pub fn client_ip(&self) -> Option<IpAddr> {
        self.client_ip
    }

    /// The level the rules weighed.
    pub fn assurance(&self) -> AuthLevel {
        self.assurance
    }

    /// The methods the session records.
    pub fn amr(&self) -> &[String] {
        &self.amr
    }

    /// The device the sign-in came from, as its User-Agent fingerprint and
    /// header: not decided by the rules, recorded on the session.
    #[must_use]
    pub fn from_device(mut self, fingerprint: Option<Uuid>, user_agent: Option<String>) -> Self {
        self.user_agent_fingerprint = fingerprint;
        self.user_agent = user_agent;
        self
    }

    /// The invite the authority that signed the user in confirmed to be
    /// theirs: not decided by the rules, recorded on the full session.
    #[must_use]
    pub fn invited_by(mut self, invitation: Option<InviteId>) -> Self {
        self.invitation = invitation;
        self
    }

    /// This admission holding its commit to `fence` too: the policy epoch the
    /// operation it completes was admitted under. None when the two epochs
    /// differ: the settings moved between the two reads.
    #[must_use]
    pub fn held_to(mut self, fence: Option<ActorFence>) -> Option<Self> {
        match (self.fence, fence) {
            (_, None) => Some(self),
            (None, Some(fence)) => {
                self.fence = Some(fence);
                Some(self)
            }
            (Some(own), Some(other)) if own == other => Some(self),
            (Some(_), Some(_)) => None,
        }
    }

    /// The session to commit, with the fence it is held to. `full` makes the
    /// owner's new full session for the owner and address (its lifetime and
    /// scopes); it is used only for an admitted full session. The decided
    /// authentication then replaces whatever `full` set for it.
    pub fn into_session(
        self,
        full: impl FnOnce(O, Option<IpAddr>) -> Session<O>,
    ) -> (Session<O>, Option<ActorFence>) {
        let mut session = match self.kind {
            AdmittedKind::Full => {
                let mut session = full(self.owner.clone(), self.client_ip);
                session.profile_id = self.owner;
                session.ip_address = self.client_ip;
                session.is_provisional = false;
                session.invitation = self.invitation;
                session
            }
            AdmittedKind::AwaitingSecondFactor { .. } => Session::new_awaiting_second_factor(
                self.owner,
                self.client_ip,
                self.assurance,
                self.amr.clone(),
            ),
            AdmittedKind::Mailbox => Session::new_provisional(self.owner, self.client_ip),
        };
        session.assurance_level = self.assurance;
        session.amr = self.amr;
        session.authenticated_at = self.authenticated_at;
        session.elevation = self.elevation;
        session.external_sign_in = self.external_sign_in;
        session.device = self.device;
        session.user_agent_fingerprint = self.user_agent_fingerprint;
        session.user_agent = self.user_agent;
        (session, self.fence)
    }
}

#[cfg(test)]
mod tests;
