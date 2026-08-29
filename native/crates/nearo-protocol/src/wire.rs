use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::{DeviceDescriptor, TransferManifest};

pub const MAX_CONTROL_FRAME_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferRoute {
    LanQuic,
    PeerToPeerWifi,
    DirectIpv6Quic,
    InternetQuic,
    WebRtcData,
    RelayQuic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySet {
    pub protocol_versions: Vec<u16>,
    pub routes: Vec<TransferRoute>,
    pub max_chunk_size: u32,
    pub supports_resume: bool,
    pub supports_folders: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum ControlMessage {
    Hello {
        device: DeviceDescriptor,
        capabilities: CapabilitySet,
        nonce: String,
    },
    Offer(TransferManifest),
    Decision(TransferDecision),
    ChunkReady(ChunkHeader),
    ResumeRequest {
        session_id: Uuid,
        missing_chunks: Vec<(Uuid, u32)>,
    },
    Complete {
        session_id: Uuid,
    },
    Verification(VerificationResult),
    Cancel {
        session_id: Uuid,
        reason: CancelReason,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferDecision {
    pub session_id: Uuid,
    pub accepted: bool,
    pub selected_route: Option<TransferRoute>,
    pub accepted_file_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkHeader {
    pub session_id: Uuid,
    pub file_id: Uuid,
    pub chunk_index: u32,
    pub encoded_length: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationResult {
    pub session_id: Uuid,
    pub verified: bool,
    pub damaged_chunks: Vec<(Uuid, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelReason {
    UserDeclined,
    UserCancelled,
    IntegrityFailure,
    SourceChanged,
    NoViableRoute,
    ProtocolError,
}

pub fn encode_control(message: &ControlMessage) -> Result<Vec<u8>, ProtocolError> {
    let payload = serde_json::to_vec(message)?;
    if payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge(payload.len()));
    }
    let length =
        u32::try_from(payload.len()).map_err(|_| ProtocolError::FrameTooLarge(payload.len()))?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

pub fn decode_control(frame: &[u8]) -> Result<ControlMessage, ProtocolError> {
    if frame.len() < 4 {
        return Err(ProtocolError::TruncatedFrame);
    }
    let length = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if length > MAX_CONTROL_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge(length));
    }
    if frame.len() != length + 4 {
        return Err(ProtocolError::LengthMismatch {
            declared: length,
            actual: frame.len() - 4,
        });
    }
    Ok(serde_json::from_slice(&frame[4..])?)
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("control frame is truncated")]
    TruncatedFrame,
    #[error("control frame is too large: {0} bytes")]
    FrameTooLarge(usize),
    #[error("control frame declared {declared} bytes but contained {actual}")]
    LengthMismatch { declared: usize, actual: usize },
    #[error("invalid control message: {0}")]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_frame_round_trips() {
        let message = ControlMessage::Complete {
            session_id: Uuid::now_v7(),
        };
        let frame = encode_control(&message).expect("encode");
        assert_eq!(decode_control(&frame).expect("decode"), message);
    }

    #[test]
    fn rejects_length_mismatch() {
        let error = decode_control(&[0, 0, 0, 2, b'{']).expect_err("invalid frame");
        assert!(matches!(error, ProtocolError::LengthMismatch { .. }));
    }
}
