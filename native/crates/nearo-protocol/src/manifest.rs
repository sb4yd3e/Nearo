use serde::{Deserialize, Serialize};
use std::path::{Component, Path};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    DOMAIN_TRANSFER_MANIFEST, DeviceIdentity, PROTOCOL_VERSION, identity::verify_signature,
};

pub const CHUNK_SIZE_DEFAULT: u32 = 4 * 1024 * 1024;
/// Matches the transport's chunk-frame ceiling; a larger value could never be sent.
pub const CHUNK_SIZE_MAX: u32 = 16 * 1024 * 1024;
/// Bounds the work a single offer can create before the user has seen it.
pub const MAX_FILES_PER_TRANSFER: usize = 10_000;
/// One file cannot need more chunks than this at the smallest useful chunk size.
pub const MAX_CHUNKS_PER_FILE: usize = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceDescriptor {
    pub id: Uuid,
    pub display_name: String,
    /// Lowercase hex Ed25519 public key. Device-key persistence is platform-owned.
    pub identity_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkDigest {
    pub index: u32,
    pub offset: u64,
    pub length: u32,
    /// Lowercase BLAKE3 hex digest.
    pub blake3: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileManifest {
    pub id: Uuid,
    pub relative_path: String,
    pub size: u64,
    pub media_type: Option<String>,
    /// Lowercase SHA-256 hex digest of the complete file.
    pub sha256: String,
    pub chunk_size: u32,
    pub chunks: Vec<ChunkDigest>,
}

impl FileManifest {
    pub fn validate(&self) -> Result<(), ManifestError> {
        validate_relative_path(&self.relative_path)?;
        validate_hex_digest("sha256", &self.sha256, 64)?;
        if self.chunk_size == 0 {
            return Err(ManifestError::ZeroChunkSize);
        }
        if self.chunk_size > CHUNK_SIZE_MAX {
            return Err(ManifestError::ChunkSizeTooLarge(self.chunk_size));
        }
        if self.chunks.len() > MAX_CHUNKS_PER_FILE {
            return Err(ManifestError::TooManyChunks);
        }

        let mut expected_offset = 0_u64;
        for (expected_index, chunk) in self.chunks.iter().enumerate() {
            if chunk.index != u32::try_from(expected_index).unwrap_or(u32::MAX) {
                return Err(ManifestError::NonContiguousChunkIndex);
            }
            if chunk.offset != expected_offset || chunk.length == 0 {
                return Err(ManifestError::InvalidChunkLayout);
            }
            if chunk.length > self.chunk_size {
                return Err(ManifestError::InvalidChunkLayout);
            }
            validate_hex_digest("blake3", &chunk.blake3, 64)?;
            expected_offset = expected_offset
                .checked_add(u64::from(chunk.length))
                .ok_or(ManifestError::InvalidChunkLayout)?;
        }

        if expected_offset != self.size || (self.size == 0 && !self.chunks.is_empty()) {
            return Err(ManifestError::InvalidChunkLayout);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferManifest {
    pub protocol_version: u16,
    pub session_id: Uuid,
    pub sender: DeviceDescriptor,
    pub created_at_unix_ms: u64,
    pub total_bytes: u64,
    pub files: Vec<FileManifest>,
    /// Hex Ed25519 signature over every other field, made by `sender.identity_key`.
    pub signature: String,
}

/// Field order fixes the signed byte sequence; never reorder without a protocol bump.
#[derive(Serialize)]
struct ManifestSigningView<'a> {
    protocol_version: u16,
    session_id: Uuid,
    sender: &'a DeviceDescriptor,
    created_at_unix_ms: u64,
    total_bytes: u64,
    files: &'a [FileManifest],
}

impl TransferManifest {
    /// Builds a manifest signed by the local device identity.
    pub fn new(
        identity: &DeviceIdentity,
        display_name: impl Into<String>,
        created_at_unix_ms: u64,
        files: Vec<FileManifest>,
    ) -> Result<Self, ManifestError> {
        let total_bytes = files.iter().try_fold(0_u64, |sum, file| {
            sum.checked_add(file.size)
                .ok_or(ManifestError::TotalSizeOverflow)
        })?;
        let mut manifest = Self {
            protocol_version: PROTOCOL_VERSION,
            session_id: Uuid::now_v7(),
            sender: identity.descriptor(display_name),
            created_at_unix_ms,
            total_bytes,
            files,
            signature: String::new(),
        };
        manifest.validate_structure()?;
        manifest.signature = identity.sign(DOMAIN_TRANSFER_MANIFEST, &manifest.signed_bytes()?);
        Ok(manifest)
    }

    /// Validates layout and proves the manifest was signed by `sender.identity_key`.
    ///
    /// Callers must separately check that the key belongs to a trusted peer.
    pub fn validate(&self) -> Result<(), ManifestError> {
        self.validate_structure()?;
        verify_signature(
            &self.sender.identity_key,
            DOMAIN_TRANSFER_MANIFEST,
            &self.signed_bytes()?,
            &self.signature,
        )
        .map_err(|_| ManifestError::InvalidSignature)
    }

    fn signed_bytes(&self) -> Result<Vec<u8>, ManifestError> {
        serde_json::to_vec(&ManifestSigningView {
            protocol_version: self.protocol_version,
            session_id: self.session_id,
            sender: &self.sender,
            created_at_unix_ms: self.created_at_unix_ms,
            total_bytes: self.total_bytes,
            files: &self.files,
        })
        .map_err(|_| ManifestError::UnserializableManifest)
    }

    fn validate_structure(&self) -> Result<(), ManifestError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(ManifestError::UnsupportedProtocol(self.protocol_version));
        }
        if self.files.is_empty() {
            return Err(ManifestError::EmptyTransfer);
        }
        if self.files.len() > MAX_FILES_PER_TRANSFER {
            return Err(ManifestError::TooManyFiles(self.files.len()));
        }
        let mut seen_paths = std::collections::HashSet::with_capacity(self.files.len());
        let mut seen_ids = std::collections::HashSet::with_capacity(self.files.len());
        for file in &self.files {
            file.validate()?;
            if !seen_paths.insert(file.relative_path.as_str()) {
                return Err(ManifestError::DuplicateRelativePath(
                    file.relative_path.clone(),
                ));
            }
            if !seen_ids.insert(file.id) {
                return Err(ManifestError::DuplicateFileId);
            }
        }
        let calculated = self.files.iter().try_fold(0_u64, |sum, file| {
            sum.checked_add(file.size)
                .ok_or(ManifestError::TotalSizeOverflow)
        })?;
        if calculated != self.total_bytes {
            return Err(ManifestError::TotalSizeMismatch);
        }
        Ok(())
    }
}

fn validate_relative_path(value: &str) -> Result<(), ManifestError> {
    let path = Path::new(value);
    if value.is_empty() || path.is_absolute() {
        return Err(ManifestError::UnsafePath(value.to_owned()));
    }
    if path.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(ManifestError::UnsafePath(value.to_owned()));
    }
    Ok(())
}

fn validate_hex_digest(
    name: &'static str,
    value: &str,
    length: usize,
) -> Result<(), ManifestError> {
    if value.len() != length || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ManifestError::InvalidDigest(name));
    }
    Ok(())
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ManifestError {
    #[error("transfer must contain at least one file")]
    EmptyTransfer,
    #[error("unsupported protocol version {0}")]
    UnsupportedProtocol(u16),
    #[error("unsafe relative path: {0}")]
    UnsafePath(String),
    #[error("invalid {0} digest")]
    InvalidDigest(&'static str),
    #[error("chunk size cannot be zero")]
    ZeroChunkSize,
    #[error("chunk size {0} exceeds the transport limit")]
    ChunkSizeTooLarge(u32),
    #[error("file declares more chunks than the protocol allows")]
    TooManyChunks,
    #[error("transfer declares {0} files, more than the protocol allows")]
    TooManyFiles(usize),
    #[error("chunk indexes must be contiguous")]
    NonContiguousChunkIndex,
    #[error("chunk offsets and lengths do not cover the file exactly")]
    InvalidChunkLayout,
    #[error("manifest total size overflow")]
    TotalSizeOverflow,
    #[error("manifest total size does not equal the sum of file sizes")]
    TotalSizeMismatch,
    #[error("manifest lists the same relative path twice: {0}")]
    DuplicateRelativePath(String),
    #[error("manifest lists the same file id twice")]
    DuplicateFileId,
    #[error("manifest signature is not valid for the advertised sender key")]
    InvalidSignature,
    #[error("manifest could not be serialized for signing")]
    UnserializableManifest,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal() {
        assert!(matches!(
            validate_relative_path("../secrets.txt"),
            Err(ManifestError::UnsafePath(_))
        ));
    }

    #[test]
    fn accepts_nested_relative_path() {
        assert_eq!(validate_relative_path("photos/2026/image.jpg"), Ok(()));
    }

    fn file_manifest(chunk_size: u32, chunk_length: u32) -> FileManifest {
        FileManifest {
            id: Uuid::now_v7(),
            relative_path: "payload.bin".into(),
            size: u64::from(chunk_length),
            media_type: None,
            sha256: "a".repeat(64),
            chunk_size,
            chunks: vec![ChunkDigest {
                index: 0,
                offset: 0,
                length: chunk_length,
                blake3: "b".repeat(64),
            }],
        }
    }

    #[test]
    fn rejects_a_chunk_size_the_transport_could_never_carry() {
        assert!(matches!(
            file_manifest(CHUNK_SIZE_MAX + 1, 1).validate(),
            Err(ManifestError::ChunkSizeTooLarge(_))
        ));
    }

    #[test]
    fn rejects_a_chunk_longer_than_the_declared_chunk_size() {
        assert!(matches!(
            file_manifest(8, 9).validate(),
            Err(ManifestError::InvalidChunkLayout)
        ));
    }
}
