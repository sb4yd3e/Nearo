use std::{any::Any, net::SocketAddr, pin::Pin};

use async_trait::async_trait;
use nearo_core::{NetworkContext, RouteCandidate};
use nearo_protocol::TransferRoute;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use uuid::Uuid;

pub type TransportReader = Pin<Box<dyn AsyncRead + Send + Unpin + 'static>>;
pub type TransportWriter = Pin<Box<dyn AsyncWrite + Send + Unpin + 'static>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTarget {
    pub device_id: Uuid,
    pub addresses: Vec<SocketAddr>,
    /// Certificate or device-key fingerprint acquired from an authenticated pairing channel.
    pub identity_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionMetadata {
    pub route: TransferRoute,
    pub remote_address: Option<SocketAddr>,
    pub direct: bool,
    pub encrypted: bool,
}

pub struct ConnectedPeer {
    pub reader: TransportReader,
    pub writer: TransportWriter,
    pub metadata: ConnectionMetadata,
    /// Keeps transport-owned connection and endpoint handles alive for the stream lifetime.
    guard: Box<dyn Any + Send + Sync>,
}

impl ConnectedPeer {
    pub(crate) fn new(
        reader: TransportReader,
        writer: TransportWriter,
        metadata: ConnectionMetadata,
        guard: Box<dyn Any + Send + Sync>,
    ) -> Self {
        Self {
            reader,
            writer,
            metadata,
            guard,
        }
    }

    #[must_use]
    pub fn is_alive(&self) -> bool {
        let _ = &self.guard;
        true
    }
}

#[async_trait]
pub trait TransportAdapter: Send + Sync {
    fn route(&self) -> TransferRoute;

    async fn probe(
        &self,
        peer: &PeerTarget,
        context: NetworkContext,
    ) -> Result<RouteCandidate, TransportError>;

    async fn connect(&self, peer: &PeerTarget) -> Result<ConnectedPeer, TransportError>;
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("route is unavailable: {0}")]
    Unavailable(String),
    #[error("connection timed out")]
    Timeout,
    #[error("peer identity did not match the authenticated pairing")]
    IdentityMismatch,
    #[error("transport I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("transport failed: {0}")]
    Other(String),
}
