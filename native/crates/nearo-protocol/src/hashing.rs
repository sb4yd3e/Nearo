use std::{
    fs::File,
    io::{BufReader, Read},
    path::{Path, PathBuf},
    time::SystemTime,
};

use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::{ChunkDigest, FileManifest};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    pub complete_hash_matches: bool,
    pub damaged_chunks: Vec<u32>,
}

impl VerificationReport {
    #[must_use]
    pub fn is_verified(&self) -> bool {
        self.complete_hash_matches && self.damaged_chunks.is_empty()
    }
}

pub fn build_file_manifest(
    transfer_root: &Path,
    file_path: &Path,
    chunk_size: u32,
) -> Result<FileManifest, IntegrityError> {
    if chunk_size == 0 {
        return Err(IntegrityError::InvalidChunkSize);
    }
    let relative_path = safe_relative_path(transfer_root, file_path)?;
    let file = File::open(file_path)?;
    let before = FileIdentity::read(&file)?;
    let (sha256, chunks, bytes_read) = digest_reader(BufReader::new(&file), chunk_size)?;
    let after = FileIdentity::read(&file)?;

    if before != after || bytes_read != before.len {
        return Err(IntegrityError::SourceChanged(file_path.to_path_buf()));
    }

    let manifest = FileManifest {
        id: Uuid::now_v7(),
        relative_path,
        size: bytes_read,
        media_type: None,
        sha256,
        chunk_size,
        chunks,
    };
    manifest.validate()?;
    Ok(manifest)
}

/// Confirms only that a file's complete SHA-256 matches its manifest.
///
/// One pass, one digest. [`verify_file`] additionally re-hashes every chunk to say
/// *which* one is damaged, which costs a second hash over the whole file; a receiver
/// that already verified each chunk as it was committed does not need that.
pub fn verify_complete_digest(
    file_path: &Path,
    manifest: &FileManifest,
) -> Result<bool, IntegrityError> {
    manifest.validate()?;
    let mut reader = BufReader::new(File::open(file_path)?);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1 << 20];
    let mut total = 0_u64;

    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total = total
            .checked_add(u64::try_from(read).map_err(|_| IntegrityError::FileTooLarge)?)
            .ok_or(IntegrityError::FileTooLarge)?;
    }

    Ok(total == manifest.size && hex::encode(hasher.finalize()) == manifest.sha256)
}

pub fn verify_file(
    file_path: &Path,
    manifest: &FileManifest,
) -> Result<VerificationReport, IntegrityError> {
    manifest.validate()?;
    let file = File::open(file_path)?;
    let (actual_sha256, actual_chunks, bytes_read) =
        digest_reader(BufReader::new(file), manifest.chunk_size)?;

    let chunk_count = manifest.chunks.len().max(actual_chunks.len());
    let mut damaged_chunks = Vec::new();
    for index in 0..chunk_count {
        let expected = manifest.chunks.get(index).map(|chunk| &chunk.blake3);
        let actual = actual_chunks.get(index).map(|chunk| &chunk.blake3);
        if expected != actual {
            damaged_chunks.push(u32::try_from(index).unwrap_or(u32::MAX));
        }
    }

    Ok(VerificationReport {
        complete_hash_matches: bytes_read == manifest.size && actual_sha256 == manifest.sha256,
        damaged_chunks,
    })
}

fn digest_reader(
    mut reader: impl Read,
    chunk_size: u32,
) -> Result<(String, Vec<ChunkDigest>, u64), IntegrityError> {
    let chunk_size_usize =
        usize::try_from(chunk_size).map_err(|_| IntegrityError::InvalidChunkSize)?;
    let mut buffer = vec![0_u8; chunk_size_usize];
    let mut whole_file = Sha256::new();
    let mut chunks = Vec::new();
    let mut offset = 0_u64;

    loop {
        let mut filled = 0;
        while filled < buffer.len() {
            let count = reader.read(&mut buffer[filled..])?;
            if count == 0 {
                break;
            }
            filled += count;
        }
        if filled == 0 {
            break;
        }

        let bytes = &buffer[..filled];
        whole_file.update(bytes);
        chunks.push(ChunkDigest {
            index: u32::try_from(chunks.len()).map_err(|_| IntegrityError::TooManyChunks)?,
            offset,
            length: u32::try_from(filled).map_err(|_| IntegrityError::InvalidChunkSize)?,
            blake3: blake3::hash(bytes).to_hex().to_string(),
        });
        offset = offset
            .checked_add(u64::try_from(filled).map_err(|_| IntegrityError::FileTooLarge)?)
            .ok_or(IntegrityError::FileTooLarge)?;

        if filled < buffer.len() {
            break;
        }
    }

    Ok((hex::encode(whole_file.finalize()), chunks, offset))
}

fn safe_relative_path(root: &Path, file_path: &Path) -> Result<String, IntegrityError> {
    let relative = file_path
        .strip_prefix(root)
        .map_err(|_| IntegrityError::OutsideTransferRoot(file_path.to_path_buf()))?;
    let value = relative
        .to_str()
        .ok_or_else(|| IntegrityError::NonUtf8Path(relative.to_path_buf()))?
        .replace('\\', "/");
    if value.is_empty() {
        return Err(IntegrityError::OutsideTransferRoot(file_path.to_path_buf()));
    }
    Ok(value)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileIdentity {
    len: u64,
    modified: Option<SystemTime>,
}

impl FileIdentity {
    fn read(file: &File) -> Result<Self, std::io::Error> {
        let metadata = file.metadata()?;
        Ok(Self {
            len: metadata.len(),
            modified: metadata.modified().ok(),
        })
    }
}

#[derive(Debug, Error)]
pub enum IntegrityError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("manifest error: {0}")]
    Manifest(#[from] crate::ManifestError),
    #[error("chunk size must be greater than zero")]
    InvalidChunkSize,
    #[error("file is outside transfer root: {0}")]
    OutsideTransferRoot(PathBuf),
    #[error("path is not valid UTF-8: {0}")]
    NonUtf8Path(PathBuf),
    #[error("source file changed while it was being hashed: {0}")]
    SourceChanged(PathBuf),
    #[error("file is too large for this platform")]
    FileTooLarge,
    #[error("file has too many chunks")]
    TooManyChunks,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write};

    #[test]
    fn builds_and_verifies_manifest() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("hello.txt");
        std::fs::write(&path, b"hello hybrid transport").expect("write fixture");

        let manifest = build_file_manifest(directory.path(), &path, 8).expect("manifest");
        let report = verify_file(&path, &manifest).expect("verification");

        assert!(report.is_verified());
        assert_eq!(manifest.chunks.len(), 3);
    }

    #[test]
    fn the_complete_digest_check_agrees_with_the_full_verification() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("payload.bin");
        std::fs::write(&path, b"aaaabbbbcccc").expect("write fixture");
        let manifest = build_file_manifest(directory.path(), &path, 4).expect("manifest");

        assert!(verify_complete_digest(&path, &manifest).expect("verification"));

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open fixture");
        file.seek(SeekFrom::Start(5)).expect("seek");
        file.write_all(b"X").expect("corrupt fixture");
        drop(file);

        assert!(!verify_complete_digest(&path, &manifest).expect("verification"));
    }

    #[test]
    fn the_complete_digest_check_rejects_a_truncated_file() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("short.bin");
        std::fs::write(&path, b"aaaabbbb").expect("write fixture");
        let manifest = build_file_manifest(directory.path(), &path, 4).expect("manifest");
        std::fs::write(&path, b"aaaa").expect("truncate fixture");

        assert!(!verify_complete_digest(&path, &manifest).expect("verification"));
    }

    #[test]
    fn identifies_the_damaged_chunk() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("payload.bin");
        std::fs::write(&path, b"aaaabbbbcccc").expect("write fixture");
        let manifest = build_file_manifest(directory.path(), &path, 4).expect("manifest");

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open fixture");
        file.seek(SeekFrom::Start(5)).expect("seek");
        file.write_all(b"X").expect("corrupt fixture");

        let report = verify_file(&path, &manifest).expect("verification");
        assert!(!report.complete_hash_matches);
        assert_eq!(report.damaged_chunks, vec![1]);
    }
}
