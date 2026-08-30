//! Two full runtimes pair over a pairing payload and transfer a file end to end.
//!
//! This is the in-process stand-in for the two-machine LAN run: everything but
//! the physical network is the production path — signed pairing, the trust
//! store, pinned QUIC, the offer prompt, and verified disk-backed delivery.

use std::{path::PathBuf, sync::Arc, time::Duration};

use async_trait::async_trait;
use nearo_bridge::{
    NearoBridge, OfferIdRequest, PairRequest, Platform, SendFilesRequest, TransferIdRequest,
    TransferStatus, UpdateSettingsRequest,
};
use nearo_runtime::{FilePicker, NearoRuntime, RuntimeConfig};
use tokio::time::{sleep, timeout};

const SETTLE: Duration = Duration::from_millis(50);
const DEADLINE: Duration = Duration::from_secs(20);

struct StaticPicker {
    files: Vec<PathBuf>,
    folders: Vec<PathBuf>,
}

impl StaticPicker {
    fn files(files: Vec<PathBuf>) -> Self {
        Self {
            files,
            folders: Vec::new(),
        }
    }

    fn folder(folder: PathBuf) -> Self {
        Self {
            files: Vec::new(),
            folders: vec![folder],
        }
    }
}

#[async_trait]
impl FilePicker for StaticPicker {
    async fn pick_files(&self) -> Result<Vec<PathBuf>, nearo_bridge::BridgeError> {
        Ok(self.files.clone())
    }

    async fn pick_folders(&self) -> Result<Vec<PathBuf>, nearo_bridge::BridgeError> {
        Ok(self.folders.clone())
    }
}

struct Device {
    runtime: Arc<NearoRuntime>,
    _data: tempfile::TempDir,
    downloads: tempfile::TempDir,
}

async fn device(name: &str, picker: StaticPicker) -> Device {
    let data = tempfile::tempdir().expect("data directory");
    let downloads = tempfile::tempdir().expect("download directory");
    let runtime = NearoRuntime::start(
        RuntimeConfig {
            data_directory: data.path().to_path_buf(),
            download_directory: downloads.path().to_path_buf(),
            platform: Some(Platform::Macos),
            version: "0.0.0-test".into(),
            default_device_name: name.to_owned(),
        },
        Arc::new(picker),
    )
    .await
    .expect("runtime starts");
    Device {
        runtime,
        _data: data,
        downloads,
    }
}

/// Discovery is not needed for the transfer itself; keep the tests off the LAN.
async fn go_quiet(device: &Device, name: &str) {
    device
        .runtime
        .update_settings(UpdateSettingsRequest {
            name: name.to_owned(),
            discoverable: false,
            require_acceptance: true,
        })
        .await
        .expect("settings saved");
}

async fn pairing_payload(device: &Device) -> String {
    device
        .runtime
        .refresh_pairing()
        .await
        .expect("pairing material");
    device
        .runtime
        .state()
        .await
        .expect("state")
        .pairing
        .expect("pairing state")
        .payload
        .expect("pairing payload")
}

/// Accepts the first offer the device presents, then reports its id.
async fn accept_first_offer(device: &Arc<NearoRuntime>) -> String {
    let runtime = Arc::clone(device);
    timeout(DEADLINE, async move {
        loop {
            let state = runtime.state().await.expect("state");
            if let Some(offer) = state.incoming_offers.first() {
                runtime
                    .accept_offer(OfferIdRequest {
                        offer_id: offer.id.clone(),
                    })
                    .await
                    .expect("accept offer");
                return offer.id.clone();
            }
            sleep(SETTLE).await;
        }
    })
    .await
    .expect("an offer arrives")
}

async fn wait_for_status(device: &Device, status: TransferStatus) {
    timeout(DEADLINE, async {
        loop {
            let state = device.runtime.state().await.expect("state");
            match state.transfer.as_ref().map(|transfer| transfer.status) {
                Some(current) if current == status => return,
                Some(TransferStatus::Failed) if status != TransferStatus::Failed => {
                    panic!("transfer failed: {:?}", state.transfer)
                }
                _ => sleep(SETTLE).await,
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("transfer never reached {status:?}"));
}

fn payload_file(bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().expect("source directory");
    let path = directory.path().join("holiday.bin");
    std::fs::write(&path, bytes).expect("write source");
    (directory, path)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paired_devices_transfer_a_verified_file() {
    let bytes: Vec<u8> = (0..3_000_000_u32).map(|index| index as u8).collect();
    let (_source, source_path) = payload_file(&bytes);

    let receiver = device("Receiver", StaticPicker::files(Vec::new())).await;
    let sender = device("Sender", StaticPicker::files(vec![source_path])).await;
    go_quiet(&receiver, "Receiver").await;
    go_quiet(&sender, "Sender").await;

    // The sender scans the receiver's QR payload.
    let payload = pairing_payload(&receiver).await;
    sender
        .runtime
        .pair(PairRequest::Payload { payload })
        .await
        .expect("pairing succeeds");

    let peers = sender.runtime.state().await.expect("state").peers;
    assert_eq!(peers.len(), 1, "the receiver becomes a trusted peer");
    let peer_id = peers[0].id.clone();
    assert_eq!(peers[0].name, "Receiver");

    let selected = sender.runtime.pick_files().await.expect("pick files");
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].size, bytes.len() as u64);

    let accepting = tokio::spawn({
        let runtime = Arc::clone(&receiver.runtime);
        async move { accept_first_offer(&runtime).await }
    });

    sender
        .runtime
        .send_files(SendFilesRequest {
            peer_id,
            file_ids: selected.iter().map(|file| file.id.clone()).collect(),
        })
        .await
        .expect("send starts");

    accepting.await.expect("offer accepted");
    wait_for_status(&sender, TransferStatus::Completed).await;
    wait_for_status(&receiver, TransferStatus::Completed).await;

    let published = receiver.downloads.path().join("holiday.bin");
    assert_eq!(
        std::fs::read(&published).expect("read published file"),
        bytes,
        "the published file must be byte-identical to the source"
    );

    let transfer = sender
        .runtime
        .state()
        .await
        .expect("state")
        .transfer
        .expect("transfer");
    assert_eq!(transfer.bytes_confirmed, transfer.total_bytes);
    assert_eq!(transfer.route.as_deref(), Some("LAN · Direct"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_declined_offer_publishes_nothing() {
    let (_source, source_path) = payload_file(b"declined payload");
    let receiver = device("Receiver", StaticPicker::files(Vec::new())).await;
    let sender = device("Sender", StaticPicker::files(vec![source_path])).await;
    go_quiet(&receiver, "Receiver").await;
    go_quiet(&sender, "Sender").await;

    let payload = pairing_payload(&receiver).await;
    sender
        .runtime
        .pair(PairRequest::Payload { payload })
        .await
        .expect("pairing succeeds");
    let peer_id = sender.runtime.state().await.expect("state").peers[0]
        .id
        .clone();
    let selected = sender.runtime.pick_files().await.expect("pick files");

    let declining = tokio::spawn({
        let runtime = Arc::clone(&receiver.runtime);
        async move {
            timeout(DEADLINE, async {
                loop {
                    let state = runtime.state().await.expect("state");
                    if let Some(offer) = state.incoming_offers.first() {
                        runtime
                            .decline_offer(OfferIdRequest {
                                offer_id: offer.id.clone(),
                            })
                            .await
                            .expect("decline");
                        return;
                    }
                    sleep(SETTLE).await;
                }
            })
            .await
            .expect("an offer arrives");
        }
    });

    sender
        .runtime
        .send_files(SendFilesRequest {
            peer_id,
            file_ids: selected.iter().map(|file| file.id.clone()).collect(),
        })
        .await
        .expect("send starts");

    declining.await.expect("declined");
    wait_for_status(&sender, TransferStatus::Failed).await;
    assert!(!receiver.downloads.path().join("holiday.bin").exists());
    assert!(
        receiver
            .runtime
            .state()
            .await
            .expect("state")
            .incoming_offers
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_pairing_window_rejects_an_unknown_device() {
    let (_source, source_path) = payload_file(b"unpaired payload");
    let receiver = device("Receiver", StaticPicker::files(Vec::new())).await;
    let stranger = device("Stranger", StaticPicker::files(vec![source_path])).await;
    go_quiet(&receiver, "Receiver").await;
    go_quiet(&stranger, "Stranger").await;

    // The stranger holds a copy of the receiver's pairing payload, so it can pin
    // and dial the connection — but the receiver has stopped offering to pair.
    let payload = pairing_payload(&receiver).await;
    stranger
        .runtime
        .pair(PairRequest::Payload { payload })
        .await
        .expect("stranger pins the receiver");
    receiver.runtime.close_pairing_window();

    let peer_id = stranger.runtime.state().await.expect("state").peers[0]
        .id
        .clone();
    let selected = stranger.runtime.pick_files().await.expect("pick files");

    stranger
        .runtime
        .send_files(SendFilesRequest {
            peer_id,
            file_ids: selected.iter().map(|file| file.id.clone()).collect(),
        })
        .await
        .expect("send starts");

    wait_for_status(&stranger, TransferStatus::Failed).await;
    assert!(!receiver.downloads.path().join("holiday.bin").exists());
    let state = receiver.runtime.state().await.expect("state");
    assert!(
        state.transfer.is_none(),
        "an untrusted offer must never open a transfer"
    );
    assert!(
        state.incoming_offers.is_empty(),
        "an untrusted offer must never reach the user"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accepting_an_offer_closes_the_pairing_window() {
    let (_source, source_path) = payload_file(b"first arrival");
    let receiver = device("Receiver", StaticPicker::files(Vec::new())).await;
    let first = device("First", StaticPicker::files(vec![source_path.clone()])).await;
    let second = device("Second", StaticPicker::files(vec![source_path])).await;
    for (device, name) in [
        (&receiver, "Receiver"),
        (&first, "First"),
        (&second, "Second"),
    ] {
        go_quiet(device, name).await;
    }

    // Both devices scanned the same QR; only the confirmed one gets trusted.
    let payload = pairing_payload(&receiver).await;
    for device in [&first, &second] {
        device
            .runtime
            .pair(PairRequest::Payload {
                payload: payload.clone(),
            })
            .await
            .expect("pins the receiver");
    }

    let accepting = tokio::spawn({
        let runtime = Arc::clone(&receiver.runtime);
        async move { accept_first_offer(&runtime).await }
    });
    send_all(&first).await;
    accepting.await.expect("offer accepted");
    wait_for_status(&first, TransferStatus::Completed).await;

    assert!(
        receiver
            .runtime
            .state()
            .await
            .expect("state")
            .pairing
            .is_none(),
        "accepting an unknown device must consume the pairing window"
    );

    send_all(&second).await;
    wait_for_status(&second, TransferStatus::Failed).await;
    assert!(
        receiver
            .runtime
            .state()
            .await
            .expect("state")
            .incoming_offers
            .is_empty(),
        "the second holder of the same payload must not reach the user"
    );
}

/// Sends every file this device picked to the single peer it trusts.
async fn send_all(device: &Device) {
    let peer_id = device.runtime.state().await.expect("state").peers[0]
        .id
        .clone();
    let selected = device.runtime.pick_files().await.expect("pick files");
    device
        .runtime
        .send_files(SendFilesRequest {
            peer_id,
            file_ids: selected.iter().map(|file| file.id.clone()).collect(),
        })
        .await
        .expect("send starts");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identity_and_pairings_survive_a_restart() {
    let data = tempfile::tempdir().expect("data directory");
    let downloads = tempfile::tempdir().expect("download directory");
    let config = || RuntimeConfig {
        data_directory: data.path().to_path_buf(),
        download_directory: downloads.path().to_path_buf(),
        platform: Some(Platform::Macos),
        version: "0.0.0-test".into(),
        default_device_name: "Restarting".into(),
    };

    let first = NearoRuntime::start(config(), Arc::new(StaticPicker::files(Vec::new())))
        .await
        .expect("first start");
    first
        .update_settings(UpdateSettingsRequest {
            name: "Restarting".into(),
            discoverable: false,
            require_acceptance: true,
        })
        .await
        .expect("settings");
    first.refresh_pairing().await.expect("pairing");
    let before = first.state().await.expect("state");
    let first_qr_code = before.pairing.expect("pairing").code;
    drop(first);

    let second = NearoRuntime::start(config(), Arc::new(StaticPicker::files(Vec::new())))
        .await
        .expect("second start");
    second.refresh_pairing().await.expect("pairing");
    let after = second.state().await.expect("state");

    assert_eq!(after.device.id, before.device.id, "device id persists");
    assert_eq!(
        after.pairing.expect("pairing").code,
        first_qr_code,
        "the QUIC certificate persists, so existing pairings keep working"
    );
}

/// Real mDNS on the machine's network. Multicast is usually unavailable in CI
/// containers, so this is opt in: `cargo test -p nearo-runtime -- --ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a network interface with working multicast"]
async fn devices_discover_each_other_over_mdns() {
    let receiver = device("Nearo Receiver", StaticPicker::files(Vec::new())).await;
    let sender = device("Nearo Sender", StaticPicker::files(Vec::new())).await;
    for (device, name) in [(&receiver, "Nearo Receiver"), (&sender, "Nearo Sender")] {
        device
            .runtime
            .update_settings(UpdateSettingsRequest {
                name: name.to_owned(),
                discoverable: true,
                require_acceptance: true,
            })
            .await
            .expect("settings saved");
    }

    // Pair first, so the discovered device has somewhere to appear.
    let payload = pairing_payload(&receiver).await;
    sender
        .runtime
        .pair(PairRequest::Payload { payload })
        .await
        .expect("pairing succeeds");

    timeout(Duration::from_secs(30), async {
        loop {
            sender.runtime.refresh_peers().await.expect("refresh");
            let peers = sender.runtime.state().await.expect("state").peers;
            if peers.iter().any(|peer| peer.online) {
                return;
            }
            sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the paired device is discovered over mDNS");
}

/// Waits until the device reports a transfer and returns its id.
async fn active_transfer_id(device: &Device) -> String {
    timeout(DEADLINE, async {
        loop {
            if let Some(transfer) = device.runtime.state().await.expect("state").transfer {
                return transfer.id;
            }
            sleep(SETTLE).await;
        }
    })
    .await
    .expect("a transfer starts")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_frees_the_transfer_slot() {
    let (_source, source_path) = payload_file(b"never accepted");
    let receiver = device("Receiver", StaticPicker::files(Vec::new())).await;
    let sender = device("Sender", StaticPicker::files(vec![source_path])).await;
    go_quiet(&receiver, "Receiver").await;
    go_quiet(&sender, "Sender").await;

    let payload = pairing_payload(&receiver).await;
    sender
        .runtime
        .pair(PairRequest::Payload { payload })
        .await
        .expect("pairing succeeds");

    // The receiver never answers, so the sender sits in awaiting_acceptance.
    send_all(&sender).await;
    let transfer_id = active_transfer_id(&sender).await;
    sender
        .runtime
        .cancel_transfer(TransferIdRequest {
            transfer_id: transfer_id.clone(),
        })
        .await
        .expect("cancel");
    wait_for_status(&sender, TransferStatus::Cancelled).await;

    // The slot must be free again, or the device is stuck until it restarts.
    send_all(&sender).await;
    let second = active_transfer_id(&sender).await;
    assert_ne!(second, transfer_id, "a new transfer claims the slot");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_receive_keeps_its_staging_and_resumes() {
    // Large enough that the transfer is still running when the cancel lands.
    let bytes: Vec<u8> = (0..64_u32 * 1024 * 1024)
        .map(|index| index.wrapping_mul(2_654_435_761) as u8)
        .collect();
    let (_source, source_path) = payload_file(&bytes);

    let receiver = device("Receiver", StaticPicker::files(Vec::new())).await;
    let sender = device("Sender", StaticPicker::files(vec![source_path])).await;
    go_quiet(&receiver, "Receiver").await;
    go_quiet(&sender, "Sender").await;
    let payload = pairing_payload(&receiver).await;
    sender
        .runtime
        .pair(PairRequest::Payload { payload })
        .await
        .expect("pairing succeeds");

    let accepting = tokio::spawn({
        let runtime = Arc::clone(&receiver.runtime);
        async move { accept_first_offer(&runtime).await }
    });
    send_all(&sender).await;
    accepting.await.expect("offer accepted");

    // Cancel on the receiving side once bytes have actually been committed.
    let transfer_id = timeout(DEADLINE, async {
        loop {
            let state = receiver.runtime.state().await.expect("state");
            if let Some(transfer) = state
                .transfer
                .filter(|t| t.bytes_confirmed > 0 && t.bytes_confirmed < t.total_bytes)
            {
                return transfer.id;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("partial progress is observed");

    receiver
        .runtime
        .cancel_transfer(TransferIdRequest {
            transfer_id: transfer_id.clone(),
        })
        .await
        .expect("cancel");
    wait_for_status(&receiver, TransferStatus::Cancelled).await;

    assert!(
        !receiver.downloads.path().join("holiday.bin").exists(),
        "a cancelled transfer publishes nothing"
    );
    let staging = receiver.downloads.path().join("holiday.bin.nearopart");
    assert!(staging.exists(), "the .part staging must survive a cancel");

    // Resuming: the receiver is already trusted, so a second offer goes through.
    let accepting = tokio::spawn({
        let runtime = Arc::clone(&receiver.runtime);
        async move { accept_first_offer(&runtime).await }
    });
    send_all(&sender).await;
    accepting.await.expect("second offer accepted");
    wait_for_status(&receiver, TransferStatus::Completed).await;

    assert_eq!(
        std::fs::read(receiver.downloads.path().join("holiday.bin")).expect("published"),
        bytes,
        "the resumed file must be byte-identical to the source"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renaming_the_device_reissues_the_pairing_bundle() {
    let device = device("Before", StaticPicker::files(Vec::new())).await;
    device.runtime.refresh_pairing().await.expect("pairing");
    let before = device
        .runtime
        .state()
        .await
        .expect("state")
        .pairing
        .expect("pairing");

    // Exercises the settings path while pairing material is live: the advertised
    // name is inside the signed bundle, so it has to be rebuilt.
    device
        .runtime
        .update_settings(UpdateSettingsRequest {
            name: "After".into(),
            discoverable: false,
            require_acceptance: true,
        })
        .await
        .expect("settings saved");

    let state = device.runtime.state().await.expect("state");
    assert_eq!(state.device.name, "After");
    let after = state.pairing.expect("pairing still offered");
    assert_ne!(
        after.payload, before.payload,
        "the bundle must carry the new name"
    );
    assert_eq!(
        after.code, before.code,
        "the verification code follows the keys, not the name"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whole_folder_arrives_with_its_structure() {
    let base = tempfile::tempdir().expect("base");
    let folder = base.path().join("Holiday");
    std::fs::create_dir_all(folder.join("2026/beach")).expect("tree");
    std::fs::write(folder.join("readme.txt"), b"top level").expect("file");
    std::fs::write(folder.join("2026/beach/wave.bin"), b"nested payload").expect("file");

    let receiver = device("Receiver", StaticPicker::files(Vec::new())).await;
    let sender = device("Sender", StaticPicker::folder(folder)).await;
    go_quiet(&receiver, "Receiver").await;
    go_quiet(&sender, "Sender").await;

    let payload = pairing_payload(&receiver).await;
    sender
        .runtime
        .pair(PairRequest::Payload { payload })
        .await
        .expect("pairing succeeds");

    let selected = sender.runtime.pick_folder().await.expect("pick folder");
    let mut names: Vec<String> = selected.iter().map(|file| file.name.clone()).collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "Holiday/2026/beach/wave.bin".to_owned(),
            "Holiday/readme.txt".to_owned(),
        ]
    );

    let accepting = tokio::spawn({
        let runtime = Arc::clone(&receiver.runtime);
        async move { accept_first_offer(&runtime).await }
    });
    let peer_id = sender.runtime.state().await.expect("state").peers[0]
        .id
        .clone();
    sender
        .runtime
        .send_files(SendFilesRequest {
            peer_id,
            file_ids: selected.iter().map(|file| file.id.clone()).collect(),
        })
        .await
        .expect("send starts");
    accepting.await.expect("offer accepted");
    wait_for_status(&receiver, TransferStatus::Completed).await;

    let root = receiver.downloads.path().join("Holiday");
    assert_eq!(
        std::fs::read(root.join("readme.txt")).expect("top level file"),
        b"top level"
    );
    assert_eq!(
        std::fs::read(root.join("2026/beach/wave.bin")).expect("nested file"),
        b"nested payload"
    );
}
