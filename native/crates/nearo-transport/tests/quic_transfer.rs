//! End-to-end transfer over a certificate-pinned QUIC loopback connection.

use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use nearo_protocol::{
    ChunkHeader, ControlMessage, DeviceDescriptor, DeviceIdentity, TransferManifest, TransferRoute,
    build_file_manifest,
};
use nearo_transport::{
    ConnectedPeer, PeerTarget, QuicDirectAdapter, QuicIdentity, QuicListener, TransportAdapter,
    read_control, receive_transfer, send_transfer, write_chunk, write_control,
};
use tokio::sync::mpsc;
use uuid::Uuid;

const CHUNK_SIZE: u32 = 1024 * 1024;
const PAYLOAD_BYTES: usize = 8 * 1024 * 1024 + 7;

struct Loopback {
    listener: Arc<QuicListener>,
    certificate: Vec<u8>,
    fingerprint: String,
    address: SocketAddr,
}

fn loopback() -> Loopback {
    let identity = QuicIdentity::generate().expect("QUIC identity");
    let listener =
        QuicListener::bind("127.0.0.1:0".parse().expect("address"), &identity).expect("listener");
    Loopback {
        certificate: listener.certificate_der().to_vec(),
        fingerprint: listener.fingerprint().to_owned(),
        address: listener.local_addr().expect("listener address"),
        listener: Arc::new(listener),
    }
}

async fn dial(loopback: &Loopback) -> ConnectedPeer {
    let adapter = QuicDirectAdapter::new(
        "127.0.0.1:0".parse().expect("address"),
        &loopback.certificate,
        TransferRoute::LanQuic,
    )
    .expect("client adapter");
    adapter
        .connect(&PeerTarget {
            device_id: Uuid::now_v7(),
            addresses: vec![loopback.address],
            identity_fingerprint: loopback.fingerprint.clone(),
        })
        .await
        .expect("client connection")
}

/// Deterministic, incompressible-enough payload so chunk digests differ.
fn payload(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| (index.wrapping_mul(31).wrapping_add(index >> 8)) as u8)
        .collect()
}

struct Fixture {
    _source: tempfile::TempDir,
    source_root: PathBuf,
    destination: tempfile::TempDir,
    manifest: TransferManifest,
    sender_key: String,
    receiver: DeviceDescriptor,
    receiver_key: String,
    bytes: Vec<u8>,
}

fn fixture() -> Fixture {
    let source = tempfile::tempdir().expect("source directory");
    let bytes = payload(PAYLOAD_BYTES);
    let path = source.path().join("archive.bin");
    std::fs::write(&path, &bytes).expect("write source");

    let file = build_file_manifest(source.path(), &path, CHUNK_SIZE).expect("file manifest");
    let identity = DeviceIdentity::generate().expect("device identity");
    let manifest = TransferManifest::new(&identity, "Sender", 1_700_000_000_000, vec![file])
        .expect("transfer manifest");
    let receiver_identity = DeviceIdentity::generate().expect("receiver identity");

    Fixture {
        source_root: source.path().to_path_buf(),
        _source: source,
        destination: tempfile::tempdir().expect("destination directory"),
        sender_key: identity.public_key_hex(),
        receiver_key: receiver_identity.public_key_hex(),
        receiver: receiver_identity.descriptor("Receiver"),
        manifest,
        bytes,
    }
}

/// Resolves every manifest file id to the single fixture file.
fn source_lookup(root: PathBuf, relative_path: String) -> impl Fn(Uuid) -> Option<PathBuf> {
    move |_| Some(root.join(&relative_path))
}

async fn accept_everything(manifest: &TransferManifest) -> Option<Vec<Uuid>> {
    Some(manifest.files.iter().map(|file| file.id).collect())
}

fn trusts(key: String) -> impl Fn(&DeviceDescriptor) -> bool {
    move |device| device.identity_key == key
}

#[tokio::test]
async fn transfers_and_verifies_a_multi_megabyte_file() {
    let fixture = fixture();
    let loopback = loopback();
    let listener = Arc::clone(&loopback.listener);
    let destination = fixture.destination.path().to_path_buf();
    let sender_key = fixture.sender_key.clone();
    let receiver = fixture.receiver.clone();

    let receiving = tokio::spawn(async move {
        let mut peer = listener.accept().await.expect("accepted connection");
        let mut committed = 0_u64;
        let published = receive_transfer(
            &mut peer,
            &receiver,
            &destination,
            trusts(sender_key),
            accept_everything,
            &mut |bytes| committed = bytes,
        )
        .await;
        (published, committed)
    });

    let mut peer = dial(&loopback).await;
    let mut sent = 0_u64;
    let sending = send_transfer(
        &mut peer,
        &fixture.manifest,
        &fixture.receiver_key,
        source_lookup(
            fixture.source_root.clone(),
            fixture.manifest.files[0].relative_path.clone(),
        ),
        &mut |bytes| sent = bytes,
    )
    .await;

    let (published, committed) = receiving.await.expect("receiver task");
    let published = published.expect("receive");
    sending.expect("send");
    assert_eq!(published.len(), 1);
    assert_eq!(sent, fixture.manifest.total_bytes);
    assert_eq!(committed, fixture.manifest.total_bytes);
    assert_eq!(
        std::fs::read(&published[0]).expect("read published"),
        fixture.bytes,
        "received bytes must be identical to the source"
    );
    assert_eq!(
        published[0].file_name().and_then(|name| name.to_str()),
        Some("archive.bin")
    );
}

#[tokio::test]
async fn resumes_after_the_first_connection_drops() {
    let fixture = fixture();
    let manifest = fixture.manifest.clone();
    let destination = fixture.destination.path().to_path_buf();
    let sender_key = fixture.sender_key.clone();
    let chunk_count = manifest.files[0].chunks.len();
    assert!(chunk_count > 2, "fixture must span several chunks");

    // First attempt: send exactly one chunk, then drop the connection.
    let first = loopback();
    let listener = Arc::clone(&first.listener);
    let first_destination = destination.clone();
    let first_key = sender_key.clone();
    let first_receiver_device = fixture.receiver.clone();
    let (progress_tx, mut progress_rx) = mpsc::unbounded_channel();
    let first_receiver = tokio::spawn(async move {
        let mut peer = listener.accept().await.expect("accepted connection");
        receive_transfer(
            &mut peer,
            &first_receiver_device,
            &first_destination,
            trusts(first_key),
            accept_everything,
            &mut |bytes| {
                if bytes > 0 {
                    let _ = progress_tx.send(bytes);
                }
            },
        )
        .await
    });

    let mut peer = dial(&first).await;
    send_one_chunk_then_stop(&mut peer, &manifest, &fixture.source_root).await;
    // Wait until the receiver has durably committed that chunk before tearing
    // the connection down, so the interruption point is deterministic.
    let committed = progress_rx.recv().await.expect("committed chunk");
    assert_eq!(committed, manifest.files[0].chunks[0].length as u64);
    drop(peer);

    assert!(
        first_receiver.await.expect("receiver task").is_err(),
        "an interrupted transfer must not report success"
    );
    assert!(
        !destination.join("archive.bin").exists(),
        "nothing may be published before verification"
    );

    // Second attempt: a fresh connection completes only the missing chunks.
    let second = loopback();
    let listener = Arc::clone(&second.listener);
    let resumed_destination = destination.clone();
    let resumed_receiver = fixture.receiver.clone();
    let receiving = tokio::spawn(async move {
        let mut peer = listener.accept().await.expect("accepted connection");
        receive_transfer(
            &mut peer,
            &resumed_receiver,
            &resumed_destination,
            trusts(sender_key),
            accept_everything,
            &mut |_| {},
        )
        .await
        .expect("resumed receive")
    });

    let mut peer = dial(&second).await;
    let mut resent = 0_u64;
    send_transfer(
        &mut peer,
        &manifest,
        &fixture.receiver_key,
        source_lookup(
            fixture.source_root.clone(),
            manifest.files[0].relative_path.clone(),
        ),
        &mut |bytes| resent = bytes,
    )
    .await
    .expect("resumed send");

    let published = receiving.await.expect("receiver task");
    assert_eq!(
        std::fs::read(&published[0]).expect("read published"),
        fixture.bytes
    );
    assert!(
        resent < manifest.total_bytes,
        "resume must skip the chunk already committed ({resent} of {})",
        manifest.total_bytes
    );
}

/// Drives the handshake by hand so the interruption point is deterministic.
async fn send_one_chunk_then_stop(
    peer: &mut ConnectedPeer,
    manifest: &TransferManifest,
    source_root: &std::path::Path,
) {
    let hello = ControlMessage::Hello {
        device: manifest.sender.clone(),
        capabilities: nearo_protocol::CapabilitySet {
            protocol_versions: vec![nearo_protocol::PROTOCOL_VERSION],
            routes: vec![TransferRoute::LanQuic],
            max_chunk_size: CHUNK_SIZE,
            supports_resume: true,
            supports_folders: true,
        },
        nonce: "0123456789abcdef0123456789abcdef".to_owned(),
    };
    write_control(&mut peer.writer, &hello)
        .await
        .expect("write hello");
    read_control(&mut peer.reader).await.expect("read hello");
    write_control(&mut peer.writer, &ControlMessage::Offer(manifest.clone()))
        .await
        .expect("write offer");
    read_control(&mut peer.reader).await.expect("read decision");
    read_control(&mut peer.reader)
        .await
        .expect("read resume request");

    let file = &manifest.files[0];
    let chunk = &file.chunks[0];
    let bytes = std::fs::read(source_root.join(&file.relative_path)).expect("read source");
    write_chunk(
        &mut peer.writer,
        &ChunkHeader {
            session_id: manifest.session_id,
            file_id: file.id,
            chunk_index: 0,
            encoded_length: chunk.length,
        },
        &bytes[..chunk.length as usize],
    )
    .await
    .expect("write first chunk");
}
