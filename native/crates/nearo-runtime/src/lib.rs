//! Desktop Nearo runtime.
//!
//! Implements [`nearo_bridge::NearoBridge`] on top of the shared protocol,
//! transfer, and transport crates. A platform shell supplies directories and a
//! native file picker, then forwards bridge calls and state snapshots.

mod pairing;
mod runtime;
mod store;

pub use pairing::{PAIRING_TTL_MS, discovery_id, verification_code};
pub use runtime::{FilePicker, NearoRuntime, RuntimeConfig, peer_verification_code};
pub use store::{Settings, StoreError, TrustStore, TrustedPeer};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("storage error: {0}")]
    Io(#[from] std::io::Error),
    #[error("device identity error: {0}")]
    Identity(#[from] nearo_protocol::IdentityError),
    #[error("stored settings error: {0}")]
    Store(#[from] StoreError),
    #[error("network transport error: {0}")]
    Transport(#[from] nearo_transport::TransportError),
    #[error("LAN discovery error: {0}")]
    Discovery(#[from] nearo_transport::DiscoveryError),
    #[error("pairing error: {0}")]
    Pairing(String),
    #[error("transfer error: {0}")]
    Transfer(String),
}
