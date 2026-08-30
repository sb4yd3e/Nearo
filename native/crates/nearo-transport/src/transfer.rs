//! One transfer session over any connected transport.
//!
//! The exchange is `Hello → Offer → Decision → ResumeRequest → chunks →
//! Complete → Verification`. The receiver commits nothing outside its `.part`
//! staging area and publishes a file only after the complete SHA-256 matches
//! the signed manifest.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use nearo_core::{ReceiverError, TransferReceiver};
use nearo_protocol::{
    CancelReason, CapabilitySet, ChunkHeader, ControlMessage, DeviceDescriptor, PROTOCOL_VERSION,
    TransferDecision, TransferManifest, TransferRoute, VerificationResult,
};
use thiserror::Error;
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
};
use uuid::Uuid;

use crate::{
    ConnectedPeer, FramingError, read_chunk_payload, read_control, write_chunk, write_control,
};

/// Sends `manifest`, resolving each file's bytes through `source_path`.
///
/// `expected_peer_key` is the receiver's Ed25519 public key as recorded during
/// pairing; the transfer aborts before the offer if the peer announces another.
/// `source_path` maps a manifest file id to its location on disk, so callers can
/// send files that do not share a parent directory.
/// `progress` receives the running total of bytes handed to the transport.
/// The returned future resolves only after the receiver reports verification.
pub async fn send_transfer(
    peer: &mut ConnectedPeer,
    manifest: &TransferManifest,
    expected_peer_key: &str,
    source_path: impl Fn(Uuid) -> Option<PathBuf>,
    progress: &mut impl FnMut(u64),
) -> Result<(), TransferError> {
    manifest.validate()?;

    write_control(
        &mut peer.writer,
        &hello(manifest.sender.clone(), peer.metadata.route),
    )
    .await?;
    let remote = expect_hello(read_control(&mut peer.reader).await?)?;
    // The QUIC certificate is already pinned to this peer; this also binds the
    // transfer to the device key the user actually paired with.
    if remote.identity_key != expected_peer_key {
        return Err(TransferError::UntrustedSender);
    }

    write_control(&mut peer.writer, &ControlMessage::Offer(manifest.clone())).await?;

    let decision = match read_control(&mut peer.reader).await? {
        ControlMessage::Decision(decision) => decision,
        ControlMessage::Cancel { reason, .. } => return Err(TransferError::Cancelled(reason)),
        other => return Err(TransferError::UnexpectedMessage(name_of(&other))),
    };
    if decision.session_id != manifest.session_id {
        return Err(TransferError::SessionMismatch);
    }
    if !decision.accepted {
        return Err(TransferError::Declined);
    }

    let requested = match read_control(&mut peer.reader).await? {
        ControlMessage::ResumeRequest {
            session_id,
            missing_chunks,
        } if session_id == manifest.session_id => missing_chunks,
        ControlMessage::ResumeRequest { .. } => return Err(TransferError::SessionMismatch),
        ControlMessage::Cancel { reason, .. } => return Err(TransferError::Cancelled(reason)),
        other => return Err(TransferError::UnexpectedMessage(name_of(&other))),
    };

    let mut sent = 0_u64;
    for (file_id, chunk_index) in requested {
        let file = manifest
            .files
            .iter()
            .find(|file| file.id == file_id)
            .ok_or(TransferError::UnknownFile)?;
        if !decision.accepted_file_ids.contains(&file_id) {
            return Err(TransferError::UnknownFile);
        }
        let chunk = file
            .chunks
            .get(chunk_index as usize)
            .ok_or(TransferError::UnknownChunk)?;

        let path = source_path(file_id).ok_or(TransferError::UnknownFile)?;
        let mut source = File::open(path).await?;
        source.seek(std::io::SeekFrom::Start(chunk.offset)).await?;
        let mut bytes = vec![0_u8; chunk.length as usize];
        source.read_exact(&mut bytes).await?;
        if blake3::hash(&bytes).to_hex().as_str() != chunk.blake3 {
            return Err(TransferError::SourceChanged(file.relative_path.clone()));
        }

        write_chunk(
            &mut peer.writer,
            &ChunkHeader {
                session_id: manifest.session_id,
                file_id,
                chunk_index,
                encoded_length: chunk.length,
            },
            &bytes,
        )
        .await?;
        sent = sent.saturating_add(u64::from(chunk.length));
        progress(sent);
    }

    write_control(
        &mut peer.writer,
        &ControlMessage::Complete {
            session_id: manifest.session_id,
        },
    )
    .await?;

    let outcome = match read_control(&mut peer.reader).await? {
        ControlMessage::Verification(VerificationResult {
            session_id,
            verified: true,
            ..
        }) if session_id == manifest.session_id => Ok(()),
        ControlMessage::Verification(_) => Err(TransferError::RemoteVerificationFailed),
        ControlMessage::Cancel { reason, .. } => Err(TransferError::Cancelled(reason)),
        other => Err(TransferError::UnexpectedMessage(name_of(&other))),
    };
    // Signals the receiver that the final frame arrived, so it can release the
    // connection without discarding data still in flight.
    let _ = peer.writer.shutdown().await;
    outcome
}

/// Receives one offered transfer into `destination_root`.
///
/// `is_trusted` decides whether the offering device was paired with this one; a
/// manifest signed by any other key is declined before a byte is written.
/// `decide` then asks the user, returning the file ids to receive or `None` to
/// decline. It is awaited, so it may block on a real prompt.
pub async fn receive_transfer(
    peer: &mut ConnectedPeer,
    local_device: &DeviceDescriptor,
    destination_root: &Path,
    is_trusted: impl Fn(&DeviceDescriptor) -> bool,
    decide: impl AsyncFnOnce(&TransferManifest) -> Option<Vec<Uuid>>,
    progress: &mut impl FnMut(u64),
) -> Result<Vec<PathBuf>, TransferError> {
    expect_hello(read_control(&mut peer.reader).await?)?;
    // Announce this device, never echo the peer's own descriptor back: the
    // sender authenticates the responder against the key it paired with.
    write_control(
        &mut peer.writer,
        &hello(local_device.clone(), peer.metadata.route),
    )
    .await?;

    let manifest = match read_control(&mut peer.reader).await? {
        ControlMessage::Offer(manifest) => manifest,
        ControlMessage::Cancel { reason, .. } => return Err(TransferError::Cancelled(reason)),
        other => return Err(TransferError::UnexpectedMessage(name_of(&other))),
    };
    // Proves the manifest was signed by the key it advertises...
    manifest.validate()?;
    // ...and that the key belongs to a device this one has paired with.
    if !is_trusted(&manifest.sender) {
        decline(peer, manifest.session_id).await?;
        return Err(TransferError::UntrustedSender);
    }

    let Some(accepted_file_ids) = decide(&manifest).await else {
        decline(peer, manifest.session_id).await?;
        return Err(TransferError::Declined);
    };

    let mut receiver = match TransferReceiver::open(destination_root, &manifest, &accepted_file_ids)
    {
        Ok(receiver) => receiver,
        Err(error) => {
            decline(peer, manifest.session_id).await?;
            return Err(error.into());
        }
    };

    write_control(
        &mut peer.writer,
        &ControlMessage::Decision(TransferDecision {
            session_id: manifest.session_id,
            accepted: true,
            selected_route: Some(peer.metadata.route),
            accepted_file_ids,
        }),
    )
    .await?;
    write_control(
        &mut peer.writer,
        &ControlMessage::ResumeRequest {
            session_id: manifest.session_id,
            missing_chunks: receiver.missing_chunks(),
        },
    )
    .await?;
    progress(receiver.bytes_committed());

    let maximum_chunk = manifest
        .files
        .iter()
        .map(|file| file.chunk_size)
        .max()
        .unwrap_or(0);

    loop {
        match read_control(&mut peer.reader).await? {
            ControlMessage::ChunkReady(header) => {
                if header.session_id != manifest.session_id {
                    return Err(TransferError::SessionMismatch);
                }
                // Bound the allocation by the negotiated chunk size, not just the
                // absolute frame ceiling, so a peer cannot force 16 MiB buffers.
                if header.encoded_length > maximum_chunk {
                    return Err(TransferError::OversizedChunk(header.encoded_length));
                }
                let bytes = read_chunk_payload(&mut peer.reader, &header).await?;
                // Committing a chunk seeks, writes and fsyncs twice; on the async
                // worker that would stall every other task on this runtime.
                let (returned, outcome) = tokio::task::spawn_blocking(move || {
                    let result = receiver.accept_chunk(header.file_id, header.chunk_index, &bytes);
                    (receiver, result)
                })
                .await
                .map_err(|_| TransferError::Incomplete)?;
                receiver = returned;
                outcome?;
                progress(receiver.bytes_committed());
            }
            ControlMessage::Complete { session_id } if session_id == manifest.session_id => break,
            ControlMessage::Cancel { reason, .. } => {
                tokio::task::spawn_blocking(move || receiver.discard())
                    .await
                    .map_err(|_| TransferError::Incomplete)?;
                return Err(TransferError::Cancelled(reason));
            }
            other => return Err(TransferError::UnexpectedMessage(name_of(&other))),
        }
    }

    if !receiver.is_complete() {
        report_verification(peer, manifest.session_id, false).await?;
        return Err(TransferError::Incomplete);
    }

    // Finalizing hashes the whole file and renames it; also blocking work.
    let finalized = tokio::task::spawn_blocking(move || receiver.finalize())
        .await
        .map_err(|_| TransferError::Incomplete)?;
    let outcome = match finalized {
        Ok(published) => {
            report_verification(peer, manifest.session_id, true).await?;
            Ok(published)
        }
        Err(error) => {
            report_verification(peer, manifest.session_id, false).await?;
            Err(error.into())
        }
    };
    wait_for_peer_close(peer).await;
    outcome
}

/// Waits, briefly, for the sender to close its half of the stream.
///
/// Dropping a QUIC connection discards frames the peer has not read yet, so the
/// verification result must be acknowledged before the receiver walks away.
async fn wait_for_peer_close(peer: &mut ConnectedPeer) {
    let mut scratch = [0_u8; 1];
    let _ = tokio::time::timeout(Duration::from_secs(10), peer.reader.read(&mut scratch)).await;
}

fn hello(device: DeviceDescriptor, route: TransferRoute) -> ControlMessage {
    ControlMessage::Hello {
        device,
        capabilities: CapabilitySet {
            protocol_versions: vec![PROTOCOL_VERSION],
            routes: vec![route],
            max_chunk_size: crate::MAX_CHUNK_FRAME_BYTES as u32,
            supports_resume: true,
            supports_folders: true,
        },
        nonce: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
    }
}

fn expect_hello(message: ControlMessage) -> Result<DeviceDescriptor, TransferError> {
    match message {
        ControlMessage::Hello {
            device,
            capabilities,
            ..
        } => {
            if !capabilities.protocol_versions.contains(&PROTOCOL_VERSION) {
                return Err(TransferError::UnsupportedProtocol);
            }
            Ok(device)
        }
        ControlMessage::Cancel { reason, .. } => Err(TransferError::Cancelled(reason)),
        other => Err(TransferError::UnexpectedMessage(name_of(&other))),
    }
}

async fn decline(peer: &mut ConnectedPeer, session_id: Uuid) -> Result<(), TransferError> {
    write_control(
        &mut peer.writer,
        &ControlMessage::Decision(TransferDecision {
            session_id,
            accepted: false,
            selected_route: None,
            accepted_file_ids: Vec::new(),
        }),
    )
    .await?;
    Ok(())
}

async fn report_verification(
    peer: &mut ConnectedPeer,
    session_id: Uuid,
    verified: bool,
) -> Result<(), TransferError> {
    write_control(
        &mut peer.writer,
        &ControlMessage::Verification(VerificationResult {
            session_id,
            verified,
            damaged_chunks: Vec::new(),
        }),
    )
    .await?;
    Ok(())
}

fn name_of(message: &ControlMessage) -> &'static str {
    match message {
        ControlMessage::Hello { .. } => "hello",
        ControlMessage::Offer(_) => "offer",
        ControlMessage::Decision(_) => "decision",
        ControlMessage::ChunkReady(_) => "chunk_ready",
        ControlMessage::ResumeRequest { .. } => "resume_request",
        ControlMessage::Complete { .. } => "complete",
        ControlMessage::Verification(_) => "verification",
        ControlMessage::Cancel { .. } => "cancel",
    }
}

#[derive(Debug, Error)]
pub enum TransferError {
    #[error("framing error: {0}")]
    Framing(#[from] FramingError),
    #[error("manifest error: {0}")]
    Manifest(#[from] nearo_protocol::ManifestError),
    #[error("receiver error: {0}")]
    Receiver(#[from] ReceiverError),
    #[error("storage error: {0}")]
    Io(#[from] std::io::Error),
    #[error("peer does not speak this protocol version")]
    UnsupportedProtocol,
    #[error("peer replied about a different transfer session")]
    SessionMismatch,
    #[error("expected another control message but received {0}")]
    UnexpectedMessage(&'static str),
    #[error("the manifest was signed by a device this peer does not trust")]
    UntrustedSender,
    #[error("the peer declined the transfer")]
    Declined,
    #[error("the transfer was cancelled: {0:?}")]
    Cancelled(CancelReason),
    #[error("peer referenced a file that is not part of this transfer")]
    UnknownFile,
    #[error("peer referenced a chunk that is not part of this file")]
    UnknownChunk,
    #[error("peer announced an oversized chunk: {0} bytes")]
    OversizedChunk(u32),
    #[error("source file changed while it was being sent: {0}")]
    SourceChanged(String),
    #[error("the transfer ended before every chunk was committed")]
    Incomplete,
    #[error("the receiver could not verify the transfer")]
    RemoteVerificationFailed,
}
