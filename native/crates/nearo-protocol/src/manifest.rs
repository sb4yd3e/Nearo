use serde::{Deserialize, Serialize};
use std::path::{Component, Path};
use thiserror::Error;
use uuid::Uuid;

use crate::PROTOCOL_VERSION;

pub const CHUNK_SIZE_DEFAULT: u32 = 4 * 1024 * 1024;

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

        let mut expected_offset = 0_u64;
        for (expected_index, chunk) in self.chunks.iter().enumerate() {
            if chunk.index != u32::try_from(expected_index).unwrap_or(u32::MAX) {
                return Err(ManifestError::NonContiguousChunkIndex);
            }
            if chunk.offset != expected_offset || chunk.length == 0 {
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
}

impl TransferManifest {
    #[must_use]
    pub fn new(
        sender: DeviceDescriptor,
        created_at_unix_ms: u64,
        files: Vec<FileManifest>,
    ) -> Self {
        let total_bytes = files.iter().map(|file| file.size).sum();
        Self {
            protocol_version: PROTOCOL_VERSION,
            session_id: Uuid::now_v7(),
            sender,
            created_at_unix_ms,
            total_bytes,
            files,
        }
    }

    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(ManifestError::UnsupportedProtocol(self.protocol_version));
        }
        if self.files.is_empty() {
            return Err(ManifestError::EmptyTransfer);
        }
        for file in &self.files {
            file.validate()?;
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
    #[error("chunk indexes must be contiguous")]
    NonContiguousChunkIndex,
    #[error("chunk offsets and lengths do not cover the file exactly")]
    InvalidChunkLayout,
    #[error("manifest total size overflow")]
    TotalSizeOverflow,
    #[error("manifest total size does not equal the sum of file sizes")]
    TotalSizeMismatch,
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
}
