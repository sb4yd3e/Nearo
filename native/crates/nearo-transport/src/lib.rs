//! Discovery and transport adapters. Platform-specific radios implement the same contract.

mod adapter;
mod discovery;
mod framing;
mod orchestrator;
mod presence;
mod quic;
mod transfer;

pub use adapter::{
    ConnectedPeer, ConnectionMetadata, PeerTarget, TransportAdapter, TransportError,
    TransportReader, TransportWriter,
};
pub use discovery::{DiscoveryError, DiscoveryEvent, LanDiscovery, PeerAdvertisement};
pub use framing::{
    FramingError, MAX_CHUNK_FRAME_BYTES, read_chunk, read_chunk_payload, read_control, write_chunk,
    write_control,
};
pub use orchestrator::{HybridConnector, HybridConnectorError};
pub use presence::{DiscoveredPeer, LanPresence, PeerListener, local_addresses};
pub use quic::{QuicDirectAdapter, QuicIdentity, QuicListener};
pub use transfer::{TransferError, receive_transfer, send_transfer};
