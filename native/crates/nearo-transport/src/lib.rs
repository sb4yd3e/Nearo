//! Discovery and transport adapters. Platform-specific radios implement the same contract.

mod adapter;
mod discovery;
mod framing;
mod orchestrator;
mod quic;

pub use adapter::{
    ConnectedPeer, ConnectionMetadata, PeerTarget, TransportAdapter, TransportError,
    TransportReader, TransportWriter,
};
pub use discovery::{DiscoveryError, DiscoveryEvent, LanDiscovery, PeerAdvertisement};
pub use framing::{FramingError, read_chunk, read_control, write_chunk, write_control};
pub use orchestrator::{HybridConnector, HybridConnectorError};
pub use quic::{QuicDirectAdapter, QuicIdentity, QuicListener};
