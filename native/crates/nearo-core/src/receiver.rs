//! Disk-backed transfer receiver: `.part` staging, a durable committed-chunk
//! bitmap, per-chunk BLAKE3 verification, and atomic finalization.
//!
//! Nothing reaches its final path before the complete SHA-256 matches the
//! authenticated manifest, and a process kill never loses more than the chunk
//! that was in flight.

use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime},
};

use nearo_protocol::{FileManifest, ManifestError, TransferManifest, verify_complete_digest};
use thiserror::Error;
use uuid::Uuid;

const PART_SUFFIX: &str = ".nearopart";
const STATE_SUFFIX: &str = ".nearostate";
/// How many `name (n).ext` variants to try before giving up on a colliding name.
const MAX_NAME_VARIANTS: u32 = 999;
/// Headroom kept free so a transfer cannot fill the disk to the last byte.
const FREE_SPACE_MARGIN: u64 = 64 * 1024 * 1024;

/// A single in-progress file backed by a `.part` staging file.
struct FileSink {
    manifest: FileManifest,
    part_path: PathBuf,
    state_path: PathBuf,
    final_path: PathBuf,
    part: File,
    state: File,
    header_length: u64,
    committed: Vec<bool>,
}

impl FileSink {
    fn open(root: &Path, manifest: FileManifest) -> Result<Self, ReceiverError> {
        let base = safe_destination(root, &manifest.relative_path)?;
        let final_path = choose_destination(&base, &manifest)?;
        let part_path = with_suffix(&final_path, PART_SUFFIX);
        let state_path = with_suffix(&final_path, STATE_SUFFIX);
        reject_symlink(&part_path)?;
        reject_symlink(&state_path)?;

        let part = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&part_path)?;
        let header = state_header(&manifest);
        let mut state = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&state_path)?;

        let chunk_count = manifest.chunks.len();
        let committed = read_committed(&mut state, &header, chunk_count)?.unwrap_or_else(|| {
            // Sidecar is absent, truncated, or describes a different manifest:
            // restart this file rather than trusting stale bytes.
            vec![false; chunk_count]
        });
        if committed.iter().all(|done| !done) {
            state.set_len(0)?;
            state.seek(SeekFrom::Start(0))?;
            state.write_all(header.as_bytes())?;
            state.write_all(&vec![b'0'; chunk_count])?;
            state.sync_data()?;
            part.set_len(manifest.size)?;
        }

        Ok(Self {
            manifest,
            part_path,
            state_path,
            final_path,
            part,
            state,
            header_length: header.len() as u64,
            committed,
        })
    }

    fn is_complete(&self) -> bool {
        self.committed.iter().all(|done| *done)
    }

    fn bytes_committed(&self) -> u64 {
        self.manifest
            .chunks
            .iter()
            .zip(&self.committed)
            .filter(|(_, done)| **done)
            .map(|(chunk, _)| u64::from(chunk.length))
            .sum()
    }

    fn accept_chunk(&mut self, index: u32, bytes: &[u8]) -> Result<u64, ReceiverError> {
        let position = usize::try_from(index).map_err(|_| ReceiverError::UnknownChunk(index))?;
        let chunk = self
            .manifest
            .chunks
            .get(position)
            .ok_or(ReceiverError::UnknownChunk(index))?;
        if self.committed[position] {
            return Ok(0);
        }
        if bytes.len() != chunk.length as usize {
            return Err(ReceiverError::ChunkLengthMismatch {
                index,
                declared: chunk.length as usize,
                actual: bytes.len(),
            });
        }
        if blake3::hash(bytes).to_hex().as_str() != chunk.blake3 {
            return Err(ReceiverError::ChunkIntegrityFailure(index));
        }

        self.part.seek(SeekFrom::Start(chunk.offset))?;
        self.part.write_all(bytes)?;
        self.part.sync_data()?;

        self.state
            .seek(SeekFrom::Start(self.header_length + u64::from(index)))?;
        self.state.write_all(b"1")?;
        self.state.sync_data()?;
        self.committed[position] = true;

        Ok(u64::from(chunk.length))
    }

    /// Verifies the complete SHA-256 and moves `.part` into its final path.
    fn finalize(mut self) -> Result<PathBuf, ReceiverError> {
        self.part.sync_all()?;
        // Every chunk was verified against its BLAKE3 digest before it was committed,
        // so the only question left is whether the whole file matches — one pass, not
        // a second full re-hash of every chunk.
        let verified = verify_complete_digest(&self.part_path, &self.manifest)
            .map_err(|error| ReceiverError::Verification(error.to_string()))?;
        if !verified {
            self.discard();
            return Err(ReceiverError::DigestMismatch(
                self.manifest.relative_path.clone(),
            ));
        }

        drop(self.part);
        drop(self.state);
        fs::rename(&self.part_path, &self.final_path)?;
        if let Some(parent) = self.final_path.parent() {
            // Persist the directory entry itself, not only the file contents.
            if let Ok(directory) = File::open(parent) {
                let _ = directory.sync_all();
            }
        }
        let _ = fs::remove_file(&self.state_path);
        Ok(self.final_path)
    }

    fn discard(&mut self) {
        let _ = fs::remove_file(&self.part_path);
        let _ = fs::remove_file(&self.state_path);
    }
}

/// Receives one authenticated transfer into `root`.
///
/// Every method here does blocking file I/O, including two fsyncs per committed
/// chunk. `nearo_transport::receive_transfer` runs them on the blocking pool; any
/// other async caller must do the same.
pub struct TransferReceiver {
    session_id: Uuid,
    files: BTreeMap<Uuid, FileSink>,
    total_bytes: u64,
}

impl TransferReceiver {
    /// Opens (or resumes) the accepted subset of `manifest` under `root`.
    ///
    /// The manifest must already have passed [`TransferManifest::validate`], and
    /// the caller must have confirmed `manifest.sender.identity_key` is trusted.
    pub fn open(
        root: &Path,
        manifest: &TransferManifest,
        accepted_file_ids: &[Uuid],
    ) -> Result<Self, ReceiverError> {
        manifest.validate()?;
        let accepted: HashSet<Uuid> = accepted_file_ids.iter().copied().collect();
        fs::create_dir_all(root)?;

        let required: u64 = manifest
            .files
            .iter()
            .filter(|file| accepted.contains(&file.id))
            .try_fold(0_u64, |sum, file| {
                sum.checked_add(file.size)
                    .ok_or(ReceiverError::TotalSizeOverflow)
            })?;
        // Refuse before writing anything rather than filling the disk and failing
        // halfway through. Resumed bytes are counted again, which is conservative.
        let available = fs4::available_space(root).unwrap_or(u64::MAX);
        if available < required.saturating_add(FREE_SPACE_MARGIN) {
            return Err(ReceiverError::InsufficientSpace {
                required,
                available,
            });
        }

        let mut files = BTreeMap::new();
        let mut total_bytes = 0_u64;
        for file in &manifest.files {
            if !accepted.contains(&file.id) {
                continue;
            }
            total_bytes = total_bytes
                .checked_add(file.size)
                .ok_or(ReceiverError::TotalSizeOverflow)?;
            files.insert(file.id, FileSink::open(root, file.clone())?);
        }
        if files.is_empty() {
            return Err(ReceiverError::NoAcceptedFiles);
        }

        Ok(Self {
            session_id: manifest.session_id,
            files,
            total_bytes,
        })
    }

    #[must_use]
    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    #[must_use]
    pub fn bytes_committed(&self) -> u64 {
        self.files.values().map(FileSink::bytes_committed).sum()
    }

    /// Chunks still needed, in `(file_id, chunk_index)` order, for `ResumeRequest`.
    #[must_use]
    pub fn missing_chunks(&self) -> Vec<(Uuid, u32)> {
        self.files
            .iter()
            .flat_map(|(id, sink)| {
                sink.committed
                    .iter()
                    .enumerate()
                    .filter(|(_, done)| !**done)
                    .map(move |(index, _)| (*id, u32::try_from(index).unwrap_or(u32::MAX)))
            })
            .collect()
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.files.values().all(FileSink::is_complete)
    }

    /// Verifies and durably commits one chunk. Duplicates are accepted and ignored.
    pub fn accept_chunk(
        &mut self,
        file_id: Uuid,
        index: u32,
        bytes: &[u8],
    ) -> Result<u64, ReceiverError> {
        self.files
            .get_mut(&file_id)
            .ok_or(ReceiverError::UnknownFile(file_id))?
            .accept_chunk(index, bytes)
    }

    /// Verifies every file end to end and atomically publishes it.
    pub fn finalize(self) -> Result<Vec<PathBuf>, ReceiverError> {
        if !self.is_complete() {
            return Err(ReceiverError::Incomplete);
        }
        let mut published = Vec::with_capacity(self.files.len());
        for (_, sink) in self.files {
            published.push(sink.finalize()?);
        }
        Ok(published)
    }

    /// Deletes every staging file for this session.
    pub fn discard(mut self) {
        for sink in self.files.values_mut() {
            sink.discard();
        }
    }
}

/// Picks where this file lands, never overwriting anything that already exists.
///
/// A staging pair left by an interrupted transfer of the *same* file wins, so a
/// resume continues in place instead of starting a new `name (2).ext`. Otherwise
/// the first variant with no final file and no foreign staging is used.
fn choose_destination(base: &Path, manifest: &FileManifest) -> Result<PathBuf, ReceiverError> {
    let header = state_header(manifest);
    let mut fresh = None;

    for index in 1..=MAX_NAME_VARIANTS {
        let candidate = name_variant(base, index);
        let state_path = with_suffix(&candidate, STATE_SUFFIX);
        if state_matches(&state_path, &header) {
            return Ok(candidate);
        }
        if fresh.is_none()
            && candidate.symlink_metadata().is_err()
            && state_path.symlink_metadata().is_err()
            && with_suffix(&candidate, PART_SUFFIX)
                .symlink_metadata()
                .is_err()
        {
            fresh = Some(candidate);
        }
    }

    fresh.ok_or_else(|| ReceiverError::DestinationExists(manifest.relative_path.clone()))
}

/// `report.pdf`, then `report (2).pdf`, `report (3).pdf`, and so on.
fn name_variant(base: &Path, index: u32) -> PathBuf {
    if index == 1 {
        return base.to_path_buf();
    }
    let stem = base
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    let suffix = base
        .extension()
        .map(|extension| format!(".{}", extension.to_string_lossy()))
        .unwrap_or_default();
    base.with_file_name(format!("{stem} ({index}){suffix}"))
}

fn state_matches(state_path: &Path, header: &str) -> bool {
    let Ok(mut file) = File::open(state_path) else {
        return false;
    };
    let mut prefix = vec![0_u8; header.len()];
    file.read_exact(&mut prefix).is_ok() && prefix == header.as_bytes()
}

/// Deletes staging left by transfers that were abandoned rather than resumed.
///
/// A cancelled transfer deliberately keeps its `.part` file so the next attempt can
/// resume from the committed-chunk bitmap, and that file is as large as the whole
/// transfer. Nothing else ever removes it, so a receiver that cancels and never
/// retries would keep the space forever. Call this at startup, when no transfer of
/// this session can own any of the files.
///
/// Returns how many staging pairs were removed.
pub fn sweep_abandoned_staging(root: &Path, older_than: Duration) -> usize {
    let Some(cutoff) = SystemTime::now().checked_sub(older_than) else {
        return 0;
    };
    sweep_directory(root, cutoff, 0)
}

/// Bounded so a symlinked or pathological tree cannot spin the sweep forever.
const MAX_SWEEP_DEPTH: u32 = 8;

fn sweep_directory(directory: &Path, cutoff: SystemTime, depth: u32) -> usize {
    if depth > MAX_SWEEP_DEPTH {
        return 0;
    }
    let Ok(entries) = fs::read_dir(directory) else {
        return 0;
    };
    let mut removed = 0;

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            removed += sweep_directory(&path, cutoff, depth + 1);
            continue;
        }
        if !path.as_os_str().to_string_lossy().ends_with(STATE_SUFFIX) {
            continue;
        }
        // The sidecar is rewritten on every committed chunk, so its modification
        // time is when the transfer last made progress.
        let stale = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .is_ok_and(|modified| modified < cutoff);
        if !stale {
            continue;
        }
        let final_path = strip_suffix(&path, STATE_SUFFIX);
        let _ = fs::remove_file(with_suffix(&final_path, PART_SUFFIX));
        if fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn strip_suffix(path: &Path, suffix: &str) -> PathBuf {
    let text = path.as_os_str().to_string_lossy();
    PathBuf::from(text.strip_suffix(suffix).unwrap_or(&text).to_string())
}

fn state_header(manifest: &FileManifest) -> String {
    format!(
        "{}:{}:{}\n",
        manifest.sha256,
        manifest.chunk_size,
        manifest.chunks.len()
    )
}

fn read_committed(
    state: &mut File,
    header: &str,
    chunk_count: usize,
) -> Result<Option<Vec<bool>>, ReceiverError> {
    let mut contents = Vec::new();
    state.seek(SeekFrom::Start(0))?;
    state.read_to_end(&mut contents)?;
    if contents.len() != header.len() + chunk_count || !contents.starts_with(header.as_bytes()) {
        return Ok(None);
    }
    let flags = &contents[header.len()..];
    if flags.iter().any(|byte| *byte != b'0' && *byte != b'1') {
        return Ok(None);
    }
    Ok(Some(flags.iter().map(|byte| *byte == b'1').collect()))
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_owned();
    value.push(suffix);
    PathBuf::from(value)
}

fn reject_symlink(path: &Path) -> Result<(), ReceiverError> {
    match path.symlink_metadata() {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(ReceiverError::UnsafeDestination(path.display().to_string()))
        }
        _ => Ok(()),
    }
}

/// Resolves `relative` under `root`, rejecting traversal and symlinked parents.
fn safe_destination(root: &Path, relative: &str) -> Result<PathBuf, ReceiverError> {
    let candidate = Path::new(relative);
    if !candidate
        .components()
        .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(ReceiverError::UnsafeDestination(relative.to_owned()));
    }
    let destination = root.join(candidate);
    let parent = destination
        .parent()
        .ok_or_else(|| ReceiverError::UnsafeDestination(relative.to_owned()))?;
    fs::create_dir_all(parent)?;

    let canonical_root = fs::canonicalize(root)?;
    let canonical_parent = fs::canonicalize(parent)?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(ReceiverError::UnsafeDestination(relative.to_owned()));
    }
    Ok(canonical_parent.join(
        destination
            .file_name()
            .ok_or_else(|| ReceiverError::UnsafeDestination(relative.to_owned()))?,
    ))
}

#[derive(Debug, Error)]
pub enum ReceiverError {
    #[error("manifest error: {0}")]
    Manifest(#[from] ManifestError),
    #[error("storage error: {0}")]
    Io(#[from] std::io::Error),
    #[error("transfer accepted no files")]
    NoAcceptedFiles,
    #[error("accepted file sizes overflow")]
    TotalSizeOverflow,
    #[error("not enough free space: {required} bytes needed, {available} available")]
    InsufficientSpace { required: u64, available: u64 },
    #[error("manifest destination is unsafe: {0}")]
    UnsafeDestination(String),
    #[error("a file already exists at the destination: {0}")]
    DestinationExists(String),
    #[error("chunk {0} is not part of this file")]
    UnknownChunk(u32),
    #[error("chunk belongs to a file that was not accepted: {0}")]
    UnknownFile(Uuid),
    #[error("chunk {index} declared {declared} bytes but contained {actual}")]
    ChunkLengthMismatch {
        index: u32,
        declared: usize,
        actual: usize,
    },
    #[error("chunk {0} failed BLAKE3 verification")]
    ChunkIntegrityFailure(u32),
    #[error("transfer is not complete")]
    Incomplete,
    #[error("verification failed: {0}")]
    Verification(String),
    #[error("complete SHA-256 did not match the manifest for {0}")]
    DigestMismatch(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use nearo_protocol::{DeviceIdentity, build_file_manifest};

    struct Fixture {
        _source: tempfile::TempDir,
        destination: tempfile::TempDir,
        manifest: TransferManifest,
        payload: Vec<u8>,
    }

    fn fixture(relative_path: &str, payload: Vec<u8>, chunk_size: u32) -> Fixture {
        let source = tempfile::tempdir().expect("source directory");
        let path = source.path().join(relative_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("source subdirectory");
        }
        fs::write(&path, &payload).expect("write source");
        let file = build_file_manifest(source.path(), &path, chunk_size).expect("file manifest");
        let identity = DeviceIdentity::generate().expect("identity");
        let manifest = TransferManifest::new(&identity, "Sender", 1_700_000_000_000, vec![file])
            .expect("manifest");
        Fixture {
            _source: source,
            destination: tempfile::tempdir().expect("destination directory"),
            manifest,
            payload,
        }
    }

    fn chunk_bytes(fixture: &Fixture, index: usize) -> Vec<u8> {
        let chunk = &fixture.manifest.files[0].chunks[index];
        let start = chunk.offset as usize;
        fixture.payload[start..start + chunk.length as usize].to_vec()
    }

    fn accepted(fixture: &Fixture) -> Vec<Uuid> {
        fixture.manifest.files.iter().map(|file| file.id).collect()
    }

    #[test]
    fn writes_verifies_and_atomically_publishes() {
        let fixture = fixture("photos/holiday.bin", b"abcdefghij".repeat(3), 8);
        let ids = accepted(&fixture);
        let mut receiver =
            TransferReceiver::open(fixture.destination.path(), &fixture.manifest, &ids)
                .expect("receiver");
        let file_id = ids[0];

        for index in 0..fixture.manifest.files[0].chunks.len() {
            receiver
                .accept_chunk(file_id, index as u32, &chunk_bytes(&fixture, index))
                .expect("chunk accepted");
        }
        assert!(receiver.is_complete());
        assert_eq!(receiver.bytes_committed(), fixture.manifest.total_bytes);

        let published = receiver.finalize().expect("finalize");
        assert_eq!(published.len(), 1);
        assert_eq!(
            fs::read(&published[0]).expect("read published"),
            fixture.payload
        );
        assert!(!with_suffix(&published[0], PART_SUFFIX).exists());
        assert!(!with_suffix(&published[0], STATE_SUFFIX).exists());
    }

    #[test]
    fn resumes_from_the_committed_bitmap_after_a_restart() {
        let fixture = fixture("resume.bin", b"0123456789".repeat(4), 8);
        let ids = accepted(&fixture);
        let file_id = ids[0];
        let chunk_count = fixture.manifest.files[0].chunks.len();

        let mut first = TransferReceiver::open(fixture.destination.path(), &fixture.manifest, &ids)
            .expect("receiver");
        first
            .accept_chunk(file_id, 0, &chunk_bytes(&fixture, 0))
            .expect("first chunk");
        drop(first);

        // A fresh process re-opens the same staging files.
        let mut resumed =
            TransferReceiver::open(fixture.destination.path(), &fixture.manifest, &ids)
                .expect("resumed receiver");
        assert_eq!(resumed.missing_chunks().len(), chunk_count - 1);
        assert_eq!(
            resumed.missing_chunks()[0],
            (file_id, 1),
            "chunk 0 must not be requested again"
        );

        for index in 1..chunk_count {
            resumed
                .accept_chunk(file_id, index as u32, &chunk_bytes(&fixture, index))
                .expect("remaining chunk");
        }
        let published = resumed.finalize().expect("finalize");
        assert_eq!(
            fs::read(&published[0]).expect("read published"),
            fixture.payload
        );
    }

    #[test]
    fn rejects_a_corrupted_chunk_before_it_is_committed() {
        let fixture = fixture("corrupt.bin", b"aaaabbbbcccc".to_vec(), 4);
        let ids = accepted(&fixture);
        let mut receiver =
            TransferReceiver::open(fixture.destination.path(), &fixture.manifest, &ids)
                .expect("receiver");

        let error = receiver
            .accept_chunk(ids[0], 1, b"XXXX")
            .expect_err("corrupted chunk");

        assert!(matches!(error, ReceiverError::ChunkIntegrityFailure(1)));
        assert!(!receiver.is_complete());
        assert_eq!(receiver.bytes_committed(), 0);
    }

    #[test]
    fn duplicate_chunks_are_idempotent() {
        let fixture = fixture("duplicate.bin", b"aaaabbbb".to_vec(), 4);
        let ids = accepted(&fixture);
        let mut receiver =
            TransferReceiver::open(fixture.destination.path(), &fixture.manifest, &ids)
                .expect("receiver");

        assert_eq!(
            receiver
                .accept_chunk(ids[0], 0, &chunk_bytes(&fixture, 0))
                .expect("first write"),
            4
        );
        assert_eq!(
            receiver
                .accept_chunk(ids[0], 0, &chunk_bytes(&fixture, 0))
                .expect("duplicate write"),
            0
        );
        assert_eq!(receiver.bytes_committed(), 4);
    }

    #[test]
    fn nothing_is_published_before_the_transfer_completes() {
        let fixture = fixture("partial.bin", b"aaaabbbb".to_vec(), 4);
        let ids = accepted(&fixture);
        let mut receiver =
            TransferReceiver::open(fixture.destination.path(), &fixture.manifest, &ids)
                .expect("receiver");
        receiver
            .accept_chunk(ids[0], 0, &chunk_bytes(&fixture, 0))
            .expect("chunk");

        assert!(matches!(
            receiver.finalize().expect_err("incomplete"),
            ReceiverError::Incomplete
        ));
        assert!(!fixture.destination.path().join("partial.bin").exists());
    }

    #[test]
    fn a_colliding_name_lands_beside_the_existing_file() {
        let fixture = fixture("photo.jpg", b"second arrival".to_vec(), 8);
        fs::write(
            fixture.destination.path().join("photo.jpg"),
            b"already here",
        )
        .expect("existing file");
        let ids = accepted(&fixture);
        let mut receiver =
            TransferReceiver::open(fixture.destination.path(), &fixture.manifest, &ids)
                .expect("receiver");

        for index in 0..fixture.manifest.files[0].chunks.len() {
            receiver
                .accept_chunk(ids[0], index as u32, &chunk_bytes(&fixture, index))
                .expect("chunk accepted");
        }
        let published = receiver.finalize().expect("finalize");

        assert_eq!(
            published[0].file_name().and_then(|name| name.to_str()),
            Some("photo (2).jpg")
        );
        assert_eq!(
            fs::read(fixture.destination.path().join("photo.jpg")).expect("original"),
            b"already here",
            "an existing file is never overwritten"
        );
        assert_eq!(fs::read(&published[0]).expect("published"), fixture.payload);
    }

    #[test]
    fn a_resumed_file_keeps_its_original_name() {
        let fixture = fixture("resume-name.bin", b"0123456789".repeat(3), 8);
        let ids = accepted(&fixture);
        let mut first = TransferReceiver::open(fixture.destination.path(), &fixture.manifest, &ids)
            .expect("receiver");
        first
            .accept_chunk(ids[0], 0, &chunk_bytes(&fixture, 0))
            .expect("first chunk");
        drop(first);

        let mut resumed =
            TransferReceiver::open(fixture.destination.path(), &fixture.manifest, &ids)
                .expect("resumed receiver");
        for index in 1..fixture.manifest.files[0].chunks.len() {
            resumed
                .accept_chunk(ids[0], index as u32, &chunk_bytes(&fixture, index))
                .expect("chunk");
        }
        let published = resumed.finalize().expect("finalize");

        assert_eq!(
            published[0].file_name().and_then(|name| name.to_str()),
            Some("resume-name.bin"),
            "resuming must not create a second variant"
        );
    }

    #[test]
    fn the_sweep_removes_abandoned_staging_but_keeps_recent_work() {
        let root = tempfile::tempdir().expect("root");
        let nested = root.path().join("photos");
        fs::create_dir_all(&nested).expect("subdirectory");

        for base in [root.path().join("old.bin"), nested.join("also-old.bin")] {
            fs::write(with_suffix(&base, PART_SUFFIX), b"partial").expect("part");
            fs::write(with_suffix(&base, STATE_SUFFIX), b"state").expect("state");
        }
        let fresh = root.path().join("fresh.bin");
        fs::write(with_suffix(&fresh, PART_SUFFIX), b"partial").expect("part");
        fs::write(with_suffix(&fresh, STATE_SUFFIX), b"state").expect("state");
        let keeper = root.path().join("finished.bin");
        fs::write(&keeper, b"a published file").expect("published");

        // Everything was written now, so nothing is older than an hour.
        assert_eq!(
            sweep_abandoned_staging(root.path(), Duration::from_secs(3600)),
            0
        );
        // With a zero cutoff every staging pair counts as abandoned.
        assert_eq!(sweep_abandoned_staging(root.path(), Duration::ZERO), 3);

        assert!(!with_suffix(&fresh, PART_SUFFIX).exists());
        assert!(!with_suffix(&fresh, STATE_SUFFIX).exists());
        assert!(
            keeper.exists(),
            "a published file must never be touched by the sweep"
        );
    }

    #[test]
    fn rejects_a_destination_outside_the_transfer_root() {
        let root = tempfile::tempdir().expect("root");
        let error = safe_destination(root.path(), "../escape.txt").expect_err("traversal");
        assert!(matches!(error, ReceiverError::UnsafeDestination(_)));
    }

    #[test]
    fn accepts_an_empty_file() {
        let fixture = fixture("empty.bin", Vec::new(), 8);
        let ids = accepted(&fixture);
        let receiver = TransferReceiver::open(fixture.destination.path(), &fixture.manifest, &ids)
            .expect("receiver");

        assert!(receiver.is_complete());
        let published = receiver.finalize().expect("finalize");
        assert!(fs::read(&published[0]).expect("read published").is_empty());
    }
}
