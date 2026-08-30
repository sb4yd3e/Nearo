//! Versioned control protocol and integrity primitives shared by every Nearo transport.

mod hashing;
mod identity;
mod manifest;
mod signaling;
mod wire;

pub use hashing::{
    IntegrityError, VerificationReport, build_file_manifest, verify_complete_digest, verify_file,
};
pub use identity::{
    DOMAIN_PAIRING_BUNDLE, DOMAIN_TRANSFER_MANIFEST, DeviceIdentity, IdentityError,
    default_identity_path, store_secret_file, verify_signature,
};
pub use manifest::{
    CHUNK_SIZE_DEFAULT, CHUNK_SIZE_MAX, ChunkDigest, DeviceDescriptor, FileManifest,
    MAX_CHUNKS_PER_FILE, MAX_FILES_PER_TRANSFER, ManifestError, TransferManifest,
};
pub use signaling::{
    PairingBundle, PairingCandidate, PairingError, SignalingMethod, decode_pairing_payload,
    encode_pairing_payload,
};
pub use wire::{
    CancelReason, CapabilitySet, ChunkHeader, ControlMessage, MAX_CONTROL_FRAME_BYTES,
    ProtocolError, TransferDecision, TransferRoute, VerificationResult, decode_control,
    encode_control,
};

/// Increment when an incompatible control-frame or manifest change is introduced.
pub const PROTOCOL_VERSION: u16 = 1;
