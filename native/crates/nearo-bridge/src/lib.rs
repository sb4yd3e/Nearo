//! Stable, serializable contract between a Nearo platform shell and the UI.
//!
//! Platform implementations own file paths, keys, certificates, network sockets,
//! and transfer bytes. This boundary intentionally exposes opaque handles only.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NearoState {
    pub runtime: RuntimeState,
    pub device: DeviceState,
    #[serde(default)]
    pub peers: Vec<PeerState>,
    pub pairing: Option<PairingState>,
    #[serde(default)]
    pub incoming_offers: Vec<IncomingOffer>,
    pub transfer: Option<TransferState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeState {
    pub ready: bool,
    pub status: Option<String>,
    pub error: Option<String>,
    pub platform: Option<Platform>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Macos,
    Windows,
    Ios,
    Android,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceState {
    pub id: String,
    pub name: String,
    pub discoverable: bool,
    pub require_acceptance: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PeerState {
    pub id: String,
    pub name: String,
    pub platform: Option<String>,
    pub route: Option<String>,
    pub online: bool,
    /// Short code derived from the peer's keys. Both devices show the same value,
    /// so two people can confirm they paired with each other.
    pub verification_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PairingState {
    /// Short code both users can read aloud to confirm they paired the right device.
    pub code: Option<String>,
    /// Unix time in milliseconds.
    pub expires_at: u64,
    pub qr_data_url: Option<String>,
    /// The `nearo://pair/v1/...` payload the QR encodes, for copy and paste.
    pub payload: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IncomingOffer {
    pub id: String,
    pub sender_name: String,
    pub files: Vec<OfferFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfferFile {
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TransferState {
    pub id: String,
    pub status: TransferStatus,
    pub peer_name: String,
    pub route: Option<String>,
    pub total_bytes: u64,
    pub bytes_confirmed: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransferStatus {
    Connecting,
    AwaitingAcceptance,
    Transferring,
    Verifying,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SelectedFile {
    /// Opaque native handle; never a filesystem path.
    pub id: String,
    /// Display name. For a file inside a chosen folder this is the path relative to
    /// that folder's parent, so the user sees the structure that will be recreated.
    /// Never absolute, and never contains a parent-directory segment.
    pub name: String,
    pub size: u64,
    /// Lowercase, 64-character SHA-256 digest.
    pub sha256: String,
}

impl SelectedFile {
    pub fn validate(&self) -> Result<(), BridgeError> {
        validate_opaque_id(&self.id)?;
        let name = self.name.trim();
        if name.is_empty()
            || name.len() > 512
            || name.contains(['\\', '\0'])
            || name.starts_with('/')
            || name
                .split('/')
                .any(|segment| segment.is_empty() || segment == "." || segment == "..")
        {
            return Err(BridgeError::InvalidInput("invalid file name"));
        }
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(BridgeError::InvalidInput("invalid SHA-256 digest"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum PairRequest {
    Payload { payload: String },
    Code { code: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SendFilesRequest {
    pub peer_id: String,
    pub file_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSettingsRequest {
    pub name: String,
    pub discoverable: bool,
    pub require_acceptance: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfferIdRequest {
    pub offer_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PeerIdRequest {
    pub peer_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TransferIdRequest {
    pub transfer_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseFilesRequest {
    pub file_ids: Vec<String>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BridgeError {
    #[error("native runtime is unavailable")]
    Unavailable,
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    #[error("operation failed")]
    OperationFailed,
    /// A user-facing message. Never build one from a path, key, or raw payload.
    #[error("{0}")]
    Failed(String),
}

pub fn validate_opaque_id(value: &str) -> Result<(), BridgeError> {
    if value.is_empty()
        || value.len() > 256
        || value.contains(['/', '\\', '\0'])
        || value == "."
        || value == ".."
    {
        return Err(BridgeError::InvalidInput("invalid opaque identifier"));
    }
    Ok(())
}

#[async_trait]
pub trait NearoBridge: Send + Sync {
    async fn initialize(&self) -> Result<(), BridgeError>;
    async fn state(&self) -> Result<NearoState, BridgeError>;
    async fn pick_files(&self) -> Result<Vec<SelectedFile>, BridgeError>;
    /// Selects one or more folders and returns every file inside them, each named
    /// by its path relative to the folder's parent.
    async fn pick_folder(&self) -> Result<Vec<SelectedFile>, BridgeError>;
    async fn release_files(&self, request: ReleaseFilesRequest) -> Result<(), BridgeError>;
    async fn refresh_peers(&self) -> Result<(), BridgeError>;
    async fn refresh_pairing(&self) -> Result<(), BridgeError>;
    async fn pair(&self, request: PairRequest) -> Result<(), BridgeError>;
    async fn send_files(&self, request: SendFilesRequest) -> Result<(), BridgeError>;
    async fn update_settings(&self, request: UpdateSettingsRequest) -> Result<(), BridgeError>;
    async fn accept_offer(&self, request: OfferIdRequest) -> Result<(), BridgeError>;
    async fn decline_offer(&self, request: OfferIdRequest) -> Result<(), BridgeError>;
    async fn cancel_transfer(&self, request: TransferIdRequest) -> Result<(), BridgeError>;
    /// Revokes a pairing. The peer must scan a fresh QR before it can send again.
    async fn forget_peer(&self, request: PeerIdRequest) -> Result<(), BridgeError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_file_accepts_an_opaque_handle_and_lowercase_sha256() {
        let file = SelectedFile {
            id: "file_01JABC".into(),
            name: "report.pdf".into(),
            size: 42,
            sha256: "a".repeat(64),
        };

        assert_eq!(file.validate(), Ok(()));
    }

    #[test]
    fn selected_file_accepts_a_relative_path_from_a_chosen_folder() {
        let nested = SelectedFile {
            id: "file_01JABC".into(),
            name: "Holiday/2026/beach.jpg".into(),
            size: 42,
            sha256: "a".repeat(64),
        };

        assert_eq!(nested.validate(), Ok(()));
    }

    #[test]
    fn selected_file_rejects_a_traversing_or_absolute_name() {
        for name in ["/etc/passwd", "../secrets.txt", "a//b.txt", "a/../b.txt"] {
            let file = SelectedFile {
                id: "file_01JABC".into(),
                name: name.into(),
                size: 1,
                sha256: "a".repeat(64),
            };
            assert!(file.validate().is_err(), "{name} must be rejected");
        }
    }

    #[test]
    fn selected_file_rejects_paths_and_non_sha256_values() {
        let path = SelectedFile {
            id: "/Users/person/private.txt".into(),
            name: "private.txt".into(),
            size: 1,
            sha256: "a".repeat(64),
        };
        let digest = SelectedFile {
            id: "file_01JABC".into(),
            name: "private.txt".into(),
            size: 1,
            sha256: "ABC".into(),
        };

        assert!(path.validate().is_err());
        assert!(digest.validate().is_err());
    }

    #[test]
    fn state_uses_the_frontend_field_names() {
        let state = NearoState {
            runtime: RuntimeState {
                ready: true,
                status: None,
                error: None,
                platform: Some(Platform::Macos),
                version: Some("0.1.0".into()),
            },
            device: DeviceState {
                id: "device_01".into(),
                name: "Mac".into(),
                discoverable: true,
                require_acceptance: true,
            },
            peers: Vec::new(),
            pairing: None,
            incoming_offers: Vec::new(),
            transfer: None,
        };

        let value = serde_json::to_value(state).expect("state serializes");
        assert_eq!(value["runtime"]["platform"], "macos");
        assert_eq!(value["device"]["requireAcceptance"], true);
        assert!(value.get("incomingOffers").is_some());
    }
}
