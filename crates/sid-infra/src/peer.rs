// SPDX-License-Identifier: AGPL-3.0-only
//! Another SID installation as this one calls it: over native gRPC, at the
//! address of the issuer it is known by.
//!
//! A scoped issuer `https://host/i/{handle}` serves its methods below its own
//! path, at `/i/{handle}/api/{package.Service}/{Method}`; a root-addressed
//! issuer, and a platform, at the gRPC path itself. The message names the
//! same handle, and the peer refuses one that differs from the path.
//!
//! Every call ends within [`CALL_TIMEOUT`]. A failed one reads the same for
//! every client ([`failure`]): never sent, refused by the peer for a stated
//! reason, or of unknown outcome.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use sid_authn::issuer::{IssuerSelector, select_issuer};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use tonic::{Code, ConnectError, Status};

use crate::deadline::{Deadline, IssuerChannel};
use crate::grpc_error::extract_error_info;

/// The longest wait for a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a call to a peer may take, its whole answer included.
pub const CALL_TIMEOUT: Duration = crate::deadline::ISSUER_CALL_TIMEOUT;
/// The longest answer read from a peer: a few generations of hybrid
/// certificates and their Roots, with ample room.
pub const MAX_ANSWER: usize = 1 << 20;
/// How long an unused connection is kept. One idle for longer may have been
/// dropped on its way without either end hearing of it.
const IDLE: Duration = Duration::from_secs(60);
/// The most peers held connected at once; past it the one unused longest is
/// let go.
const MAX_OPEN: usize = 256;

/// Why a peer cannot be called at all.
#[derive(Debug, thiserror::Error)]
pub enum PeerError {
    /// Not the address of an issuer: `https`, or `http` on a loopback host,
    /// with no query, fragment or credentials.
    #[error("{0} is not an issuer's https address")]
    Address(String),
    /// The host selected no TLS provider for this process.
    #[error("the host has not selected a TLS crypto provider")]
    ProviderNotSelected,
    /// No channel could be configured (its trust roots, its address).
    #[error("the channel to the peer: {0}")]
    Channel(#[from] tonic::transport::Error),
}

/// The connections to other installations, shared by every client of them;
/// none at first. A clone shares the same connections.
#[derive(Clone, Default)]
pub struct Peers {
    open: Arc<Mutex<HashMap<String, Open>>>,
    /// Roots trusted besides the system's.
    #[cfg(test)]
    pub(crate) trusted: Vec<tonic::transport::Certificate>,
}

struct Open {
    channel: Channel,
    used: Instant,
}

/// One peer: the channel to it, where its methods are and the handle its
/// messages name.
#[derive(Clone, Debug)]
pub struct Peer {
    channel: IssuerChannel,
    origin: http::Uri,
    handle: String,
}

impl Peer {
    /// The channel, every call over it ending within [`CALL_TIMEOUT`].
    pub fn channel(&self) -> IssuerChannel {
        self.channel.clone()
    }

    /// Where the peer's gRPC paths begin, for a client's `with_origin`.
    pub fn origin(&self) -> http::Uri {
        self.origin.clone()
    }

    /// The `issuer_handle` of a message to it; empty for a root address.
    pub fn issuer_handle(&self) -> String {
        self.handle.clone()
    }
}

impl Peers {
    /// The installation serving `issuer`, an issuer's URL or a platform's
    /// origin. Connects at the first call.
    pub fn at(&self, issuer: &str) -> Result<Peer, PeerError> {
        let address = address(issuer).ok_or_else(|| PeerError::Address(issuer.to_owned()))?;
        Ok(Peer {
            channel: Deadline::new(self.channel(&address.authority)?, CALL_TIMEOUT),
            origin: address.origin,
            handle: address.handle,
        })
    }

    /// What answers at `host` and `port` with a TLS certificate for `name`:
    /// a host found under another name than its own. It is asked as `name`,
    /// at its gRPC root. Connects at the first call.
    pub fn answering_for(&self, name: &str, host: &str, port: u16) -> Result<Peer, PeerError> {
        let refused = || PeerError::Address(format!("{host}:{port}"));
        let origin: http::Uri = match port {
            443 => format!("https://{name}"),
            port => format!("https://{name}:{port}"),
        }
        .parse()
        .map_err(|_| refused())?;
        let held_as = format!("{origin} at {host}:{port}");
        let channel = match self.held(&held_as) {
            Some(channel) => channel,
            None => {
                let endpoint = Endpoint::from_shared(format!("https://{host}:{port}"))?
                    .origin(origin.clone())
                    .connect_timeout(CONNECT_TIMEOUT)
                    .tls_config(self.tls()?.domain_name(name))?;
                self.hold(&held_as, endpoint.connect_lazy())
            }
        };
        Ok(Peer {
            channel: Deadline::new(channel, CALL_TIMEOUT),
            origin,
            handle: String::new(),
        })
    }

    /// TLS under the system's trust roots.
    fn tls(&self) -> Result<ClientTlsConfig, PeerError> {
        // Without a selected provider tonic panics building the client.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            return Err(PeerError::ProviderNotSelected);
        }
        let tls = ClientTlsConfig::new().with_native_roots();
        #[cfg(test)]
        let tls = tls.ca_certificates(self.trusted.clone());
        Ok(tls)
    }

    fn channel(&self, authority: &str) -> Result<Channel, PeerError> {
        if let Some(channel) = self.held(authority) {
            return Ok(channel);
        }
        let mut endpoint =
            Endpoint::from_shared(authority.to_owned())?.connect_timeout(CONNECT_TIMEOUT);
        if authority.starts_with("https:") {
            endpoint = endpoint.tls_config(self.tls()?)?;
        }
        Ok(self.hold(authority, endpoint.connect_lazy()))
    }

    /// Hold `channel` as the connection to `authority`. Channels are built
    /// outside the lock, as that reads the trust roots: of two built at once
    /// the first held stays.
    fn hold(&self, authority: &str, channel: Channel) -> Channel {
        let mut open = self.open.lock();
        if open.len() >= MAX_OPEN && !open.contains_key(authority) {
            let longest = open
                .iter()
                .min_by_key(|(_, open)| open.used)
                .map(|(authority, _)| authority.clone());
            if let Some(longest) = longest {
                open.remove(&longest);
            }
        }
        let held = open.entry(authority.to_owned()).or_insert(Open {
            channel,
            used: Instant::now(),
        });
        held.channel.clone()
    }

    /// The connection held to `authority`, if it is not idle too long; every
    /// other idle one is let go.
    fn held(&self, authority: &str) -> Option<Channel> {
        let now = Instant::now();
        let mut open = self.open.lock();
        open.retain(|_, open| now.duration_since(open.used) < IDLE);
        let held = open.get_mut(authority)?;
        held.used = now;
        Some(held.channel.clone())
    }
}

/// An issuer's address as a gRPC client uses it.
struct Address {
    /// Scheme, host and port.
    authority: String,
    /// The authority with the path its gRPC paths begin at.
    origin: http::Uri,
    handle: String,
}

fn address(issuer: &str) -> Option<Address> {
    let url = url::Url::parse(issuer).ok()?;
    let loopback = match url.host()? {
        url::Host::Domain(name) => name == "localhost",
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
    };
    let protected = url.scheme() == "https" || (url.scheme() == "http" && loopback);
    if !protected || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    // A query, a fragment or a malformed handle selects no issuer.
    let selector = select_issuer(issuer)?;
    let path = url.path().trim_end_matches('/');
    let below = match &selector {
        IssuerSelector::Root => path.to_owned(),
        IssuerSelector::Scoped(_) => format!("{path}{}", crate::route::API_MOUNT),
    };
    let authority = url.origin().ascii_serialization();
    Some(Address {
        origin: format!("{authority}{below}").parse().ok()?,
        handle: selector.wire().to_owned(),
        authority,
    })
}

/// How a call to a peer failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallFailure {
    /// No connection was made: the peer saw nothing.
    #[error("not sent: {0}")]
    NotSent(String),
    /// The peer decided against the request, for the reason its `ErrorInfo`
    /// states. Asking the same again changes nothing.
    #[error("refused: {reason}")]
    Refused { reason: String },
    /// Anything else: no answer, a peer that is overloaded or failing, one
    /// that does not serve the method, or an answer from something in front
    /// of it. The request may have taken effect.
    #[error("no decision: {0}")]
    Uncertain(String),
}

/// How the call `status` ended reads. Only a reason the peer stated is a
/// refusal: a bare status may come from anything on the way.
pub fn failure(status: &Status) -> CallFailure {
    let mut source = std::error::Error::source(status);
    while let Some(error) = source {
        if error.is::<ConnectError>() {
            return CallFailure::NotSent(status.message().to_owned());
        }
        source = error.source();
    }
    let reason = extract_error_info(status).map(|(reason, _, _)| reason);
    match (status.code(), reason) {
        (
            Code::Unavailable
            | Code::DeadlineExceeded
            | Code::ResourceExhausted
            | Code::Aborted
            | Code::Cancelled
            | Code::Internal
            | Code::Unknown
            | Code::DataLoss
            | Code::Unimplemented,
            Some(reason),
        ) => CallFailure::Uncertain(format!("{:?} {reason}", status.code())),
        (_, Some(reason)) => CallFailure::Refused { reason },
        (code, None) => CallFailure::Uncertain(format!("{code:?} {}", status.message())),
    }
}

#[cfg(test)]
pub(crate) mod tests;
