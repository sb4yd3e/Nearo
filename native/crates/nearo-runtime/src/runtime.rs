//! The desktop Nearo runtime: identity, trust, LAN presence, and transfers.
//!
//! This owns everything a platform shell must not: private keys, absolute paths,
//! sockets, and file bytes. The shell only forwards [`NearoBridge`] calls and
//! republishes the state snapshots this emits.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use nearo_bridge::{
    BridgeError, DeviceState, IncomingOffer, NearoBridge, NearoState, OfferFile, OfferIdRequest,
    PairRequest, PairingState, PeerIdRequest, PeerState, Platform, ReleaseFilesRequest,
    RuntimeState, SelectedFile, SendFilesRequest, TransferIdRequest, TransferState, TransferStatus,
    UpdateSettingsRequest, validate_opaque_id,
};
use nearo_core::sweep_abandoned_staging;
use nearo_protocol::{
    CHUNK_SIZE_DEFAULT, DeviceDescriptor, DeviceIdentity, FileManifest, TransferManifest,
    TransferRoute, build_file_manifest, decode_pairing_payload, default_identity_path,
};
use nearo_transport::{
    ConnectedPeer, DiscoveredPeer, LanPresence, PeerTarget, QuicDirectAdapter, QuicIdentity,
    QuicListener, TransportAdapter, TransportError, receive_transfer, send_transfer,
};
use tokio::{
    sync::{Notify, OwnedSemaphorePermit, Semaphore, broadcast, oneshot},
    task::JoinHandle,
};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::{
    RuntimeError,
    pairing::{build_pairing_state, discovery_id, verification_code},
    store::{SETTINGS_FILE, Settings, TRUST_FILE, TrustStore, load_settings, save_settings},
};

const QUIC_CERTIFICATE_FILE: &str = "quic-certificate.der";
const QUIC_PRIVATE_KEY_FILE: &str = "quic-private-key.der";
/// How long an incoming offer waits for the person in front of the screen.
const OFFER_DECISION_TIMEOUT: Duration = Duration::from_secs(120);
/// Progress arrives per chunk; publishing every one would flood the shell's IPC.
const PROGRESS_PUBLISH_INTERVAL: Duration = Duration::from_millis(120);
const MAX_SELECTED_FILES: usize = 500;
/// A folder can hold far more than a hand-picked selection, but not without limit.
const MAX_FOLDER_FILES: usize = 2_000;
/// Depth cap for the folder walk, so a deep or looping tree cannot stall the picker.
const MAX_FOLDER_DEPTH: u32 = 32;
/// Opaque file handles are kept until released; bound the map so repeated picking
/// cannot grow it without limit.
const MAX_TRACKED_FILES: usize = 2_000;
/// Concurrent inbound connections. Each holds a slot until it finishes or the
/// QUIC idle timeout closes it.
/// ponytail: a peer that connects and stays silent occupies a slot for the idle
/// timeout. Add per-address rate limiting if that ever matters outside a LAN.
const MAX_INBOUND_CONNECTIONS: usize = 8;
/// Staging older than this belongs to a transfer nobody resumed.
const ABANDONED_STAGING_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Sliding window for the offer limits below.
const OFFER_RATE_WINDOW: Duration = Duration::from_secs(60);
/// Offers accepted from one already-trusted device inside the window.
const MAX_OFFERS_PER_PEER: usize = 6;
/// Offers accepted from devices this one has never confirmed, across all of them.
/// Only the pairing window admits these at all, so the budget is deliberately small.
const MAX_OFFERS_FROM_UNKNOWN: usize = 3;

/// Everything the platform shell must supply.
pub struct RuntimeConfig {
    /// Private, app-owned directory for identity, settings, and the trust store.
    pub data_directory: PathBuf,
    /// Where verified files are published.
    pub download_directory: PathBuf,
    pub platform: Option<Platform>,
    pub version: String,
    pub default_device_name: String,
}

/// Native file selection. The runtime never receives paths from the webview.
#[async_trait]
pub trait FilePicker: Send + Sync + 'static {
    async fn pick_files(&self) -> Result<Vec<PathBuf>, BridgeError>;
    /// Selects whole folders. Their contents are walked by the runtime, not the shell.
    async fn pick_folders(&self) -> Result<Vec<PathBuf>, BridgeError>;
}

struct PickedFile {
    path: PathBuf,
    manifest: FileManifest,
}

struct PendingOffer {
    id: String,
    decision: oneshot::Sender<bool>,
}

/// Sliding-window counters that keep a peer from flooding the offer prompt.
#[derive(Default)]
struct OfferRate {
    /// Offer times per trusted device key.
    per_peer: HashMap<String, Vec<Instant>>,
    /// Offer times from devices that were not yet confirmed.
    unknown: Vec<Instant>,
}

impl OfferRate {
    /// Records an attempt and reports whether it stays inside the budget.
    fn admit(&mut self, identity_key: &str, trusted: bool) -> bool {
        let now = Instant::now();
        let in_window = |at: &Instant| now.saturating_duration_since(*at) < OFFER_RATE_WINDOW;

        // Age out every peer, not just this one, then drop the ones left empty.
        // Pruning only the current key would leave stale entries in the map forever.
        self.per_peer.retain(|_, times| {
            times.retain(in_window);
            !times.is_empty()
        });
        self.unknown.retain(in_window);

        if trusted {
            let times = self.per_peer.entry(identity_key.to_owned()).or_default();
            if times.len() >= MAX_OFFERS_PER_PEER {
                return false;
            }
            times.push(now);
        } else {
            if self.unknown.len() >= MAX_OFFERS_FROM_UNKNOWN {
                return false;
            }
            self.unknown.push(now);
        }
        true
    }
}

/// The transfer currently occupying the single transfer slot.
struct ActiveTransfer {
    id: String,
    /// Notified once to stop the transfer; the receiver keeps its `.part` staging.
    cancel: Arc<Notify>,
}

/// The mutable slice of state that is not already owned by a store.
#[derive(Default)]
struct StateModel {
    /// Set when the mDNS daemon could not start. Transfers still work through
    /// pairing, which carries the peer's addresses.
    discovery_unavailable: bool,
    pairing: Option<PairingState>,
    discovered: Vec<DiscoveredPeer>,
    incoming: Option<IncomingOffer>,
    transfer: Option<TransferState>,
}

/// Lock order, where more than one is held: `settings` → `model` → `trust`.
/// `files`, `pending_offer`, and `active_transfer` are leaves and are only ever
/// taken alone. `publish` takes the first three, so never call it while holding one.
struct Shared {
    identity: DeviceIdentity,
    settings_path: PathBuf,
    download_directory: PathBuf,
    platform: Option<Platform>,
    version: String,
    settings: Mutex<Settings>,
    trust: Mutex<TrustStore>,
    files: Mutex<HashMap<String, PickedFile>>,
    model: Mutex<StateModel>,
    pending_offer: Mutex<Option<PendingOffer>>,
    offer_rate: Mutex<OfferRate>,
    active_transfer: Mutex<Option<ActiveTransfer>>,
    updates: broadcast::Sender<NearoState>,
}

/// A running Nearo desktop runtime.
pub struct NearoRuntime {
    shared: Arc<Shared>,
    picker: Arc<dyn FilePicker>,
    listener: Arc<QuicListener>,
    /// Absent when this network offers no usable multicast; see `StateModel`.
    presence: Option<LanPresence>,
    port: u16,
    certificate_der: Vec<u8>,
    accept_loop: JoinHandle<()>,
}

impl NearoRuntime {
    /// Loads persistent state, binds the QUIC listener, and starts LAN presence.
    ///
    /// Must be called from a Tokio runtime; the QUIC endpoint is driven by it.
    pub async fn start(
        config: RuntimeConfig,
        picker: Arc<dyn FilePicker>,
    ) -> Result<Arc<Self>, RuntimeError> {
        std::fs::create_dir_all(&config.data_directory)?;
        let identity =
            DeviceIdentity::load_or_create(&default_identity_path(&config.data_directory))?;
        let quic = QuicIdentity::load_or_create(
            &config.data_directory.join(QUIC_CERTIFICATE_FILE),
            &config.data_directory.join(QUIC_PRIVATE_KEY_FILE),
        )?;
        let settings_path = config.data_directory.join(SETTINGS_FILE);
        let settings = load_settings(&settings_path, &config.default_device_name)?;
        let trust = TrustStore::load(config.data_directory.join(TRUST_FILE))?;

        // Bind IPv4 on every interface. A `[::]` socket would look more general
        // but refuses IPv4 peers on Windows, where IPV6_V6ONLY defaults on, and
        // IPv4 is the only route Phase 1 advertises.
        let listener = Arc::new(QuicListener::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            &quic,
        )?);
        let port = listener.local_addr()?.port();
        let certificate_der = quic.certificate_der().to_vec();

        let (updates, _) = broadcast::channel(32);
        let shared = Arc::new(Shared {
            identity,
            settings_path,
            download_directory: config.download_directory,
            platform: config.platform,
            version: config.version,
            settings: Mutex::new(settings),
            trust: Mutex::new(trust),
            files: Mutex::default(),
            model: Mutex::default(),
            pending_offer: Mutex::default(),
            offer_rate: Mutex::default(),
            active_transfer: Mutex::default(),
            updates,
        });

        let presence_shared = Arc::clone(&shared);
        // Discovery is a convenience: a pairing bundle already carries the peer's
        // addresses, so a network without multicast must not fail the app closed.
        let presence = LanPresence::start(Arc::new(move |peers: Vec<DiscoveredPeer>| {
            lock(&presence_shared.model).discovered = peers;
            presence_shared.publish();
        }))
        .ok();
        let presence_available = presence.is_some();
        if !presence_available {
            warn!("mDNS is unavailable on this network; pairing links still work");
            lock(&shared.model).discovery_unavailable = true;
        }

        // Reclaim space from transfers that were cancelled and never resumed. Safe
        // here because no transfer of this session can own any staging file yet.
        let sweep_root = shared.download_directory.clone();
        tokio::task::spawn_blocking(move || {
            let removed = sweep_abandoned_staging(&sweep_root, ABANDONED_STAGING_AGE);
            if removed > 0 {
                info!(removed, "swept abandoned transfer staging");
            }
        });

        let accept_shared = Arc::clone(&shared);
        let accept_listener = Arc::clone(&listener);
        let accept_loop = tokio::spawn(async move {
            accept_incoming(accept_listener, accept_shared).await;
        });

        let runtime = Arc::new(Self {
            shared,
            picker,
            listener,
            presence,
            port,
            certificate_der,
            accept_loop,
        });
        runtime.apply_presence();
        runtime.shared.publish();
        info!(
            device = %runtime.shared.identity.id(),
            port,
            discovery = presence_available,
            trusted_peers = lock(&runtime.shared.trust).peers().len(),
            "runtime started"
        );
        Ok(runtime)
    }

    /// Snapshots for the shell to forward as `nearo://state` events.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<NearoState> {
        self.shared.updates.subscribe()
    }

    /// The port the QUIC listener is bound to. Useful for diagnostics and tests.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    fn apply_presence(&self) {
        let Some(presence) = self.presence.as_ref() else {
            return;
        };
        let settings = lock(&self.shared.settings).clone();
        if settings.discoverable {
            presence.advertise(
                discovery_id(&self.shared.identity.public_key_hex()),
                settings.name,
                self.port,
            );
        } else {
            presence.stop_advertising();
        }
    }

    /// Stops offering pairing material, closing the window for unknown devices.
    ///
    /// The shell should call this when the user leaves the receive screen.
    pub fn close_pairing_window(&self) {
        self.shared.close_pairing_window();
        self.shared.publish();
    }

    /// Hashes each `(transfer_root, file)` pair and returns opaque handles for them.
    ///
    /// `transfer_root` decides the name the receiver recreates: a hand-picked file
    /// uses its own parent and so arrives flat, while a file from a chosen folder
    /// uses that folder's parent and so arrives inside it.
    async fn hash_and_track(
        &self,
        jobs: Vec<(PathBuf, PathBuf)>,
    ) -> Result<Vec<SelectedFile>, BridgeError> {
        // Hashing is CPU and disk bound; keep it off the async runtime.
        let hashed = tokio::task::spawn_blocking(move || {
            jobs.into_iter()
                .map(|(root, path)| {
                    build_file_manifest(&root, &path, CHUNK_SIZE_DEFAULT)
                        .map(|manifest| PickedFile { path, manifest })
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .await
        .map_err(|_| BridgeError::OperationFailed)?
        .map_err(|_| BridgeError::Failed("อ่านไฟล์ที่เลือกไม่สำเร็จ".to_owned()))?;

        let mut selected = Vec::with_capacity(hashed.len());
        let mut files = lock(&self.shared.files);
        for picked in hashed {
            let id = format!("file_{}", Uuid::now_v7().simple());
            selected.push(SelectedFile {
                id: id.clone(),
                name: picked.manifest.relative_path.clone(),
                size: picked.manifest.size,
                sha256: picked.manifest.sha256.clone(),
            });
            files.insert(id, picked);
        }
        prune_tracked_files(&mut files);
        drop(files);

        for file in &selected {
            file.validate()?;
        }
        Ok(selected)
    }

    fn refresh_pairing_material(&self) -> Result<(), RuntimeError> {
        let name = lock(&self.shared.settings).name.clone();
        let pairing = build_pairing_state(
            &self.shared.identity,
            &name,
            &self.certificate_der,
            self.port,
            now_unix_ms(),
        )?;
        lock(&self.shared.model).pairing = Some(pairing);
        self.shared.publish();
        Ok(())
    }
}

impl Drop for NearoRuntime {
    fn drop(&mut self) {
        self.accept_loop.abort();
        // The listener keeps the QUIC endpoint alive; dropping it closes the socket.
        let _ = &self.listener;
    }
}

impl Shared {
    fn device(&self) -> DeviceDescriptor {
        self.identity.descriptor(lock(&self.settings).name.clone())
    }

    fn snapshot(&self) -> NearoState {
        let settings = lock(&self.settings).clone();
        let model = lock(&self.model);
        let trust = lock(&self.trust);
        let discovered: HashMap<&str, &DiscoveredPeer> = model
            .discovered
            .iter()
            .map(|peer| (peer.discovery_id.as_str(), peer))
            .collect();

        let peers = trust
            .peers()
            .iter()
            .map(|peer| {
                let live = discovered.get(discovery_id(&peer.identity_key).as_str());
                let dialable = !peer.certificate_der.is_empty();
                PeerState {
                    id: peer.device_id.to_string(),
                    name: live.map_or_else(|| peer.name.clone(), |p| p.display_name.clone()),
                    platform: None,
                    route: dialable
                        .then(|| route_label(TransferRoute::LanQuic).to_owned())
                        .or_else(|| Some("ต้องสแกน QR ก่อนส่ง".to_owned())),
                    online: dialable && (live.is_some() || !peer.addresses.is_empty()),
                    verification_code: dialable
                        .then(|| verification_code(&peer.identity_key, &peer.certificate_sha256)),
                }
            })
            .collect();

        NearoState {
            runtime: RuntimeState {
                ready: true,
                status: Some(
                    if model.discovery_unavailable {
                        "ready-without-discovery"
                    } else {
                        "ready"
                    }
                    .to_owned(),
                ),
                error: None,
                platform: self.platform,
                version: Some(self.version.clone()),
            },
            device: DeviceState {
                id: self.identity.id().to_string(),
                name: settings.name,
                discoverable: settings.discoverable,
                require_acceptance: settings.require_acceptance,
            },
            peers,
            pairing: model.pairing.clone(),
            incoming_offers: model.incoming.clone().into_iter().collect(),
            transfer: model.transfer.clone(),
        }
    }

    fn publish(&self) {
        let _ = self.updates.send(self.snapshot());
    }

    /// True while this device is showing pairing material that has not expired.
    ///
    /// A device that scanned that QR in person is allowed to offer files once;
    /// accepting the offer promotes it to a trusted peer and closes the window.
    fn pairing_window_open(&self) -> bool {
        lock(&self.model)
            .pairing
            .as_ref()
            .is_some_and(|pairing| pairing.expires_at > now_unix_ms())
    }

    fn close_pairing_window(&self) {
        lock(&self.model).pairing = None;
    }

    fn transfer_is_active(&self) -> bool {
        lock(&self.model).transfer.as_ref().is_some_and(is_running)
    }

    /// Claims the single transfer slot, or reports that it is already taken.
    ///
    /// Checking and setting under one lock is what stops a send and an incoming
    /// offer from both believing they own the slot.
    fn try_begin_transfer(&self, transfer: TransferState, cancel: Arc<Notify>) -> bool {
        let id = transfer.id.clone();
        {
            let mut model = lock(&self.model);
            if model.transfer.as_ref().is_some_and(is_running) {
                return false;
            }
            model.transfer = Some(transfer);
        }
        *lock(&self.active_transfer) = Some(ActiveTransfer { id, cancel });
        self.publish();
        true
    }

    /// Releases the slot if `id` still owns it, then applies the final status.
    fn finish_transfer(&self, id: &str, apply: impl FnOnce(&mut TransferState)) {
        {
            let mut active = lock(&self.active_transfer);
            if active.as_ref().is_some_and(|current| current.id == id) {
                active.take();
            }
        }
        self.update_matching_transfer(id, apply);
    }

    fn update_matching_transfer(&self, id: &str, apply: impl FnOnce(&mut TransferState)) {
        let mut model = lock(&self.model);
        if let Some(transfer) = model.transfer.as_mut().filter(|current| current.id == id) {
            apply(transfer);
        }
        drop(model);
        self.publish();
    }
}

fn is_running(transfer: &TransferState) -> bool {
    matches!(
        transfer.status,
        TransferStatus::Connecting
            | TransferStatus::AwaitingAcceptance
            | TransferStatus::Transferring
            | TransferStatus::Verifying
    )
}

fn route_label(route: TransferRoute) -> &'static str {
    match route {
        TransferRoute::LanQuic => "LAN · Direct",
        TransferRoute::PeerToPeerWifi => "Wi-Fi · Direct",
        TransferRoute::DirectIpv6Quic | TransferRoute::InternetQuic => "Internet · Direct",
        TransferRoute::WebRtcData => "WebRTC · Direct",
        TransferRoute::RelayQuic => "Relayed",
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic inside a short state update must not take the whole runtime down.
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or_default()
}

/// Accepts inbound connections, one bounded task per peer.
async fn accept_incoming(listener: Arc<QuicListener>, shared: Arc<Shared>) {
    let slots = Arc::new(Semaphore::new(MAX_INBOUND_CONNECTIONS));
    loop {
        let peer = match listener.accept().await {
            Ok(peer) => peer,
            // The endpoint is gone; nothing further will ever arrive.
            Err(TransportError::Unavailable(_)) => break,
            Err(_) => {
                // A single failed handshake must not stop the device receiving.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            // Shed load rather than queue: the sender can retry.
            warn!(
                limit = MAX_INBOUND_CONNECTIONS,
                "refused an inbound connection"
            );
            drop(peer);
            continue;
        };
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let _ = receive_one(peer, shared, slot).await;
        });
    }
}

async fn receive_one(
    mut peer: ConnectedPeer,
    shared: Arc<Shared>,
    slot: OwnedSemaphorePermit,
) -> Result<(), RuntimeError> {
    // Held for the lifetime of this connection so the accept loop stays bounded.
    let _slot = slot;
    let local_device = shared.device();
    let destination = shared.download_directory.clone();
    let route = peer.metadata.route;

    let trust_shared = Arc::clone(&shared);
    let is_trusted = move |sender: &DeviceDescriptor| {
        lock(&trust_shared.trust).trusts_key(&sender.identity_key)
            || trust_shared.pairing_window_open()
    };

    // Set only when this connection actually opened a transfer, so a declined or
    // rejected offer never rewrites the state of an earlier one.
    let started: Arc<Mutex<Option<String>>> = Arc::default();
    let cancel = Arc::new(Notify::new());
    let decide_shared = Arc::clone(&shared);
    let decide_started = Arc::clone(&started);
    let decide_cancel = Arc::clone(&cancel);
    let decide = async move |manifest: &TransferManifest| {
        let accepted = decide_incoming_offer(&decide_shared, manifest, route, &decide_cancel).await;
        if accepted.is_some() {
            *lock(&decide_started) = Some(manifest.session_id.to_string());
        }
        accepted
    };

    let progress_shared = Arc::clone(&shared);
    let progress_started = Arc::clone(&started);
    let mut last_publish = Instant::now() - PROGRESS_PUBLISH_INTERVAL;
    let mut progress = move |bytes: u64| {
        if last_publish.elapsed() < PROGRESS_PUBLISH_INTERVAL {
            return;
        }
        last_publish = Instant::now();
        let id = lock(&progress_started).clone();
        if let Some(id) = id {
            progress_shared.update_matching_transfer(&id, |transfer| {
                transfer.status = TransferStatus::Transferring;
                transfer.bytes_confirmed = bytes;
            });
        }
    };

    // Cancelling drops the receive future between awaits; the `.part` file and its
    // committed-chunk bitmap survive, so the same transfer can be resumed.
    let outcome = tokio::select! {
        result = receive_transfer(
            &mut peer,
            &local_device,
            &destination,
            is_trusted,
            decide,
            &mut progress,
        ) => Some(result),
        () = cancel.notified() => None,
    };

    lock(&shared.pending_offer).take();
    lock(&shared.model).incoming = None;
    // Only a transfer this connection opened may be marked done or failed.
    let session_id = lock(&started).clone();
    let Some(session_id) = session_id else {
        shared.publish();
        return match outcome {
            Some(Err(error)) => {
                debug!(
                    kind = transfer_error_kind(&error),
                    "inbound connection ended without a transfer"
                );
                Err(RuntimeError::Transfer(error.to_string()))
            }
            _ => Ok(()),
        };
    };
    match outcome {
        None => {
            info!(session = %session_id, "receive cancelled; staging kept for resume");
            shared.finish_transfer(&session_id, |transfer| {
                transfer.status = TransferStatus::Cancelled;
            });
            Ok(())
        }
        Some(Ok(published)) => {
            info!(session = %session_id, files = published.len(), "receive verified");
            shared.finish_transfer(&session_id, |transfer| {
                transfer.status = TransferStatus::Completed;
                transfer.bytes_confirmed = transfer.total_bytes;
            });
            Ok(())
        }
        Some(Err(error)) => {
            warn!(session = %session_id, kind = transfer_error_kind(&error), "receive failed");
            shared.finish_transfer(&session_id, |transfer| {
                transfer.status = TransferStatus::Failed;
                transfer.error = Some("รับไฟล์ไม่สำเร็จ".to_owned());
            });
            Err(RuntimeError::Transfer(error.to_string()))
        }
    }
}

/// Presents an incoming offer and waits for the person to decide.
async fn decide_incoming_offer(
    shared: &Arc<Shared>,
    manifest: &TransferManifest,
    route: TransferRoute,
    cancel: &Arc<Notify>,
) -> Option<Vec<Uuid>> {
    if shared.transfer_is_active() {
        return None;
    }
    let accepted_file_ids: Vec<Uuid> = manifest.files.iter().map(|file| file.id).collect();
    let sender_name = manifest.sender.display_name.trim();
    let sender_name = if sender_name.is_empty() {
        "อุปกรณ์ที่จับคู่ไว้".to_owned()
    } else {
        sender_name.to_owned()
    };

    let begin = |shared: &Arc<Shared>| {
        shared.try_begin_transfer(
            TransferState {
                id: manifest.session_id.to_string(),
                status: TransferStatus::Transferring,
                peer_name: sender_name.clone(),
                route: Some(route_label(route).to_owned()),
                total_bytes: manifest.total_bytes,
                bytes_confirmed: 0,
                error: None,
            },
            Arc::clone(cancel),
        )
    };

    let already_trusted = lock(&shared.trust).trusts_key(&manifest.sender.identity_key);
    // Rate limit before the prompt: a peer that can offer can otherwise spam the
    // screen, and an unknown one only gets a handful of tries at the open window.
    if !lock(&shared.offer_rate).admit(&manifest.sender.identity_key, already_trusted) {
        warn!(
            peer = %manifest.sender.id,
            trusted = already_trusted,
            "offer refused: rate limit"
        );
        return None;
    }
    // An unknown device is always shown to the user, whatever the setting says.
    if already_trusted && !lock(&shared.settings).require_acceptance {
        return begin(shared).then_some(accepted_file_ids);
    }

    let offer_id = format!("offer_{}", manifest.session_id.simple());
    let (decision_tx, decision_rx) = oneshot::channel();
    {
        let mut model = lock(&shared.model);
        model.incoming = Some(IncomingOffer {
            id: offer_id.clone(),
            sender_name: sender_name.clone(),
            files: manifest
                .files
                .iter()
                .map(|file| OfferFile {
                    name: file.relative_path.clone(),
                    size: file.size,
                })
                .collect(),
        });
    }
    *lock(&shared.pending_offer) = Some(PendingOffer {
        id: offer_id,
        decision: decision_tx,
    });
    shared.publish();

    let accepted = matches!(
        tokio::time::timeout(OFFER_DECISION_TIMEOUT, decision_rx).await,
        Ok(Ok(true))
    );
    lock(&shared.pending_offer).take();
    lock(&shared.model).incoming = None;
    if !accepted {
        info!(session = %manifest.session_id, "offer declined or timed out");
        shared.publish();
        return None;
    }
    if !already_trusted {
        // Promote the device the user just confirmed, and close the window so a
        // second holder of the same pairing payload cannot walk in behind it.
        let remembered = crate::store::TrustedPeer {
            device_id: manifest.sender.id,
            name: sender_name.clone(),
            identity_key: manifest.sender.identity_key.clone(),
            certificate_sha256: String::new(),
            certificate_der: Vec::new(),
            addresses: Vec::new(),
            paired_at_unix_ms: now_unix_ms(),
        };
        let remembered = lock(&shared.trust).remember(remembered);
        if remembered.is_err() {
            shared.publish();
            return None;
        }
        info!(peer = %manifest.sender.id, "confirmed a new device; pairing window closed");
        shared.close_pairing_window();
    }
    info!(
        session = %manifest.session_id,
        files = manifest.files.len(),
        bytes = manifest.total_bytes,
        "offer accepted"
    );
    begin(shared).then_some(accepted_file_ids)
}

#[async_trait]
impl NearoBridge for NearoRuntime {
    async fn initialize(&self) -> Result<(), BridgeError> {
        // Everything is already running; the UI may call this more than once.
        self.shared.publish();
        Ok(())
    }

    async fn state(&self) -> Result<NearoState, BridgeError> {
        Ok(self.shared.snapshot())
    }

    async fn pick_files(&self) -> Result<Vec<SelectedFile>, BridgeError> {
        let paths = self.picker.pick_files().await?;
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        if paths.len() > MAX_SELECTED_FILES {
            return Err(BridgeError::Failed(format!(
                "เลือกได้สูงสุด {MAX_SELECTED_FILES} ไฟล์ต่อครั้ง"
            )));
        }
        // Each file is named by itself; nothing about where it came from is sent.
        let jobs = paths
            .into_iter()
            .map(|path| {
                let root = path.parent().unwrap_or(Path::new(".")).to_path_buf();
                (root, path)
            })
            .collect();
        self.hash_and_track(jobs).await
    }

    async fn pick_folder(&self) -> Result<Vec<SelectedFile>, BridgeError> {
        let folders = self.picker.pick_folders().await?;
        if folders.is_empty() {
            return Ok(Vec::new());
        }

        let jobs = tokio::task::spawn_blocking(move || collect_folder_files(&folders))
            .await
            .map_err(|_| BridgeError::OperationFailed)??;
        if jobs.is_empty() {
            return Err(BridgeError::Failed("โฟลเดอร์ที่เลือกไม่มีไฟล์".to_owned()));
        }
        self.hash_and_track(jobs).await
    }

    async fn release_files(&self, request: ReleaseFilesRequest) -> Result<(), BridgeError> {
        let mut files = lock(&self.shared.files);
        for id in &request.file_ids {
            files.remove(id);
        }
        Ok(())
    }

    async fn refresh_peers(&self) -> Result<(), BridgeError> {
        self.apply_presence();
        if let Some(presence) = self.presence.as_ref() {
            let peers = presence.peers();
            lock(&self.shared.model).discovered = peers;
        }
        self.shared.publish();
        Ok(())
    }

    async fn refresh_pairing(&self) -> Result<(), BridgeError> {
        self.refresh_pairing_material()
            .map_err(|_| BridgeError::Failed("สร้างข้อมูลการจับคู่ไม่สำเร็จ".to_owned()))
    }

    async fn pair(&self, request: PairRequest) -> Result<(), BridgeError> {
        let PairRequest::Payload { payload } = request else {
            return Err(BridgeError::Failed(
                "รหัสจับคู่ระยะไกลต้องใช้ rendezvous service ซึ่งยังไม่เปิดใช้งาน".to_owned(),
            ));
        };
        let bundle = decode_pairing_payload(payload.trim(), now_unix_ms())
            .map_err(|_| BridgeError::Failed("ข้อมูลการจับคู่ไม่ถูกต้องหรือหมดอายุ".to_owned()))?;
        if bundle.device.identity_key == self.shared.identity.public_key_hex() {
            return Err(BridgeError::Failed("นี่คือข้อมูลการจับคู่ของเครื่องนี้เอง".to_owned()));
        }
        let peer = crate::store::TrustedPeer::from_bundle(&bundle, now_unix_ms())
            .map_err(|_| BridgeError::Failed("ข้อมูลการจับคู่ไม่ถูกต้อง".to_owned()))?;
        let device_id = peer.device_id;
        lock(&self.shared.trust)
            .remember(peer)
            .map_err(|error| BridgeError::Failed(error.to_string()))?;
        info!(peer = %device_id, "paired from a pairing link");
        self.shared.publish();
        Ok(())
    }

    async fn send_files(&self, request: SendFilesRequest) -> Result<(), BridgeError> {
        validate_opaque_id(&request.peer_id)?;
        if request.file_ids.is_empty() {
            return Err(BridgeError::InvalidInput("no files selected"));
        }
        if self.shared.transfer_is_active() {
            return Err(BridgeError::Failed("มีการส่งไฟล์ที่ยังไม่เสร็จอยู่".to_owned()));
        }

        let device_id = Uuid::parse_str(&request.peer_id)
            .map_err(|_| BridgeError::InvalidInput("invalid peer identifier"))?;
        let peer = lock(&self.shared.trust)
            .find_by_device_id(device_id)
            .cloned()
            .ok_or_else(|| BridgeError::Failed("ยังไม่ได้จับคู่กับอุปกรณ์นี้".to_owned()))?;
        if peer.certificate_der.is_empty() {
            // Confirmed as a sender only; this device has never seen that peer's
            // certificate, so it cannot pin a connection to it.
            return Err(BridgeError::Failed(
                "ต้องสแกน QR ของอุปกรณ์นั้นก่อนจึงจะส่งไฟล์ไปได้".to_owned(),
            ));
        }

        let (manifest_files, sources) = {
            let files = lock(&self.shared.files);
            let mut manifest_files = Vec::with_capacity(request.file_ids.len());
            let mut sources = HashMap::new();
            for id in &request.file_ids {
                validate_opaque_id(id)?;
                let picked = files
                    .get(id)
                    .ok_or_else(|| BridgeError::Failed("ไฟล์ที่เลือกหมดอายุแล้ว".to_owned()))?;
                sources.insert(picked.manifest.id, picked.path.clone());
                manifest_files.push(picked.manifest.clone());
            }
            (manifest_files, sources)
        };

        let name = lock(&self.shared.settings).name.clone();
        let manifest =
            TransferManifest::new(&self.shared.identity, name, now_unix_ms(), manifest_files)
                .map_err(|_| BridgeError::Failed("สร้างรายการไฟล์ไม่สำเร็จ (ชื่อไฟล์ซ้ำกัน?)".to_owned()))?;

        let addresses = connect_addresses(&peer, &lock(&self.shared.model).discovered);
        if addresses.is_empty() {
            return Err(BridgeError::Failed("ยังหาที่อยู่ของอุปกรณ์ปลายทางไม่พบ".to_owned()));
        }

        let transfer_id = manifest.session_id.to_string();
        let cancel = Arc::new(Notify::new());
        if !self.shared.try_begin_transfer(
            TransferState {
                id: transfer_id.clone(),
                status: TransferStatus::Connecting,
                peer_name: peer.name.clone(),
                route: Some(route_label(TransferRoute::LanQuic).to_owned()),
                total_bytes: manifest.total_bytes,
                bytes_confirmed: 0,
                error: None,
            },
            Arc::clone(&cancel),
        ) {
            return Err(BridgeError::Failed("มีการส่งไฟล์ที่ยังไม่เสร็จอยู่".to_owned()));
        }

        info!(
            session = %transfer_id,
            peer = %peer.device_id,
            files = manifest.files.len(),
            bytes = manifest.total_bytes,
            candidates = addresses.len(),
            "send started"
        );
        let shared = Arc::clone(&self.shared);
        tokio::spawn(async move {
            let outcome = tokio::select! {
                result = run_send(&shared, &transfer_id, &peer, &manifest, &addresses, &sources)
                    => Some(result),
                () = cancel.notified() => None,
            };
            match outcome {
                None => {
                    info!(session = %transfer_id, "send cancelled");
                    shared.finish_transfer(&transfer_id, |transfer| {
                        transfer.status = TransferStatus::Cancelled;
                    });
                }
                Some(Ok(())) => {
                    info!(session = %transfer_id, "send verified by the receiver");
                    shared.finish_transfer(&transfer_id, |transfer| {
                        transfer.status = TransferStatus::Completed;
                        transfer.bytes_confirmed = transfer.total_bytes;
                    });
                }
                Some(Err(message)) => {
                    warn!(session = %transfer_id, "send failed");
                    shared.finish_transfer(&transfer_id, |transfer| {
                        transfer.status = TransferStatus::Failed;
                        transfer.error = Some(message);
                    });
                }
            }
        });
        Ok(())
    }

    async fn update_settings(&self, request: UpdateSettingsRequest) -> Result<(), BridgeError> {
        let settings = Settings {
            name: request.name,
            discoverable: request.discoverable,
            require_acceptance: request.require_acceptance,
        }
        .sanitized()
        .map_err(|error| BridgeError::Failed(error.to_string()))?;

        save_settings(&self.shared.settings_path, &settings)
            .map_err(|_| BridgeError::Failed("บันทึกการตั้งค่าไม่สำเร็จ".to_owned()))?;
        *lock(&self.shared.settings) = settings;
        self.apply_presence();
        // The advertised name is part of the signed bundle, so it must be reissued.
        let pairing_open = lock(&self.shared.model).pairing.is_some();
        if pairing_open {
            let _ = self.refresh_pairing_material();
        }
        self.shared.publish();
        Ok(())
    }

    async fn accept_offer(&self, request: OfferIdRequest) -> Result<(), BridgeError> {
        answer_offer(&self.shared, &request.offer_id, true)
    }

    async fn decline_offer(&self, request: OfferIdRequest) -> Result<(), BridgeError> {
        answer_offer(&self.shared, &request.offer_id, false)
    }

    async fn forget_peer(&self, request: PeerIdRequest) -> Result<(), BridgeError> {
        validate_opaque_id(&request.peer_id)?;
        let device_id = Uuid::parse_str(&request.peer_id)
            .map_err(|_| BridgeError::InvalidInput("invalid peer identifier"))?;
        lock(&self.shared.trust)
            .forget(device_id)
            .map_err(|_| BridgeError::Failed("ลบการจับคู่ไม่สำเร็จ".to_owned()))?;
        self.shared.publish();
        Ok(())
    }

    async fn cancel_transfer(&self, request: TransferIdRequest) -> Result<(), BridgeError> {
        validate_opaque_id(&request.transfer_id)?;
        let cancel = {
            let mut active = lock(&self.shared.active_transfer);
            match active.as_ref() {
                Some(current) if current.id == request.transfer_id => {
                    active.take().map(|current| current.cancel)
                }
                _ => None,
            }
        };
        // An interrupted receive keeps its .part staging, so the transfer resumes.
        if let Some(cancel) = cancel {
            // notify_one leaves a permit, so it works whether or not the transfer
            // task is already waiting on it.
            cancel.notify_one();
        }
        if let Some(pending) = lock(&self.shared.pending_offer).take() {
            let _ = pending.decision.send(false);
        }
        self.shared
            .update_matching_transfer(&request.transfer_id, |transfer| {
                transfer.status = TransferStatus::Cancelled;
            });
        Ok(())
    }
}

/// Lists every regular file inside the chosen folders, paired with the root that
/// names it.
///
/// Symlinks are skipped outright, in both directions: following one could walk out of
/// the chosen folder, and sending one as a file would send whatever it points at.
fn collect_folder_files(folders: &[PathBuf]) -> Result<Vec<(PathBuf, PathBuf)>, BridgeError> {
    let mut jobs = Vec::new();
    for folder in folders {
        // The folder's own name has to survive, so names are taken from its parent.
        let root = folder.parent().unwrap_or(Path::new(".")).to_path_buf();
        walk_folder(folder, &root, &mut jobs, 0)?;
    }
    Ok(jobs)
}

fn walk_folder(
    directory: &Path,
    root: &Path,
    jobs: &mut Vec<(PathBuf, PathBuf)>,
    depth: u32,
) -> Result<(), BridgeError> {
    if depth > MAX_FOLDER_DEPTH {
        return Err(BridgeError::Failed("โฟลเดอร์ซ้อนกันลึกเกินไป".to_owned()));
    }
    let entries = std::fs::read_dir(directory)
        .map_err(|_| BridgeError::Failed("เปิดโฟลเดอร์ที่เลือกไม่ได้".to_owned()))?;

    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            walk_folder(&entry.path(), root, jobs, depth + 1)?;
            continue;
        }
        if !kind.is_file() {
            continue;
        }
        if jobs.len() >= MAX_FOLDER_FILES {
            return Err(BridgeError::Failed(format!(
                "โฟลเดอร์มีไฟล์เกิน {MAX_FOLDER_FILES} ไฟล์"
            )));
        }
        jobs.push((root.to_path_buf(), entry.path()));
    }
    Ok(())
}

/// Drops the oldest handles once the map grows past its ceiling.
///
/// Ids are UUIDv7, so lexical order is arrival order.
fn prune_tracked_files(files: &mut HashMap<String, PickedFile>) {
    if files.len() <= MAX_TRACKED_FILES {
        return;
    }
    let mut ids: Vec<String> = files.keys().cloned().collect();
    ids.sort_unstable();
    for id in ids.into_iter().take(files.len() - MAX_TRACKED_FILES) {
        files.remove(&id);
    }
}

fn answer_offer(shared: &Arc<Shared>, offer_id: &str, accepted: bool) -> Result<(), BridgeError> {
    validate_opaque_id(offer_id)?;
    let pending = {
        let mut slot = lock(&shared.pending_offer);
        match slot.as_ref() {
            Some(offer) if offer.id == offer_id => slot.take(),
            _ => None,
        }
    };
    let pending = pending.ok_or_else(|| BridgeError::Failed("คำขอนี้หมดอายุแล้ว".to_owned()))?;
    let _ = pending.decision.send(accepted);
    Ok(())
}

/// Live mDNS addresses first, then the ones recorded when the peer was paired.
///
/// IPv4 only, to match the IPv4 listener; see the bind comment in `start`.
fn connect_addresses(
    peer: &crate::store::TrustedPeer,
    discovered: &[DiscoveredPeer],
) -> Vec<SocketAddr> {
    let expected = discovery_id(&peer.identity_key);
    let mut addresses: Vec<SocketAddr> = discovered
        .iter()
        .filter(|candidate| candidate.discovery_id == expected)
        .flat_map(|candidate| candidate.addresses.clone())
        .collect();
    for address in &peer.addresses {
        if !addresses.contains(address) {
            addresses.push(*address);
        }
    }
    addresses.retain(SocketAddr::is_ipv4);
    addresses
}

async fn run_send(
    shared: &Arc<Shared>,
    transfer_id: &str,
    peer: &crate::store::TrustedPeer,
    manifest: &TransferManifest,
    addresses: &[SocketAddr],
    sources: &HashMap<Uuid, PathBuf>,
) -> Result<(), String> {
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let adapter = QuicDirectAdapter::new(bind, &peer.certificate_der, TransferRoute::LanQuic)
        .map_err(|_| "เตรียมการเชื่อมต่อไม่สำเร็จ".to_owned())?;

    let mut connection = adapter
        .connect(&PeerTarget {
            device_id: peer.device_id,
            addresses: addresses.to_vec(),
            identity_fingerprint: peer.certificate_sha256.clone(),
        })
        .await
        .map_err(|error| {
            warn!(
                peer = %peer.device_id,
                kind = transport_error_kind(&error),
                "could not connect to the peer"
            );
            "เชื่อมต่ออุปกรณ์ปลายทางไม่ได้".to_owned()
        })?;

    shared.update_matching_transfer(transfer_id, |transfer| {
        transfer.status = TransferStatus::AwaitingAcceptance;
    });

    let progress_shared = Arc::clone(shared);
    let progress_id = transfer_id.to_owned();
    let mut last_publish = Instant::now() - PROGRESS_PUBLISH_INTERVAL;
    let mut progress = move |bytes: u64| {
        if last_publish.elapsed() < PROGRESS_PUBLISH_INTERVAL {
            return;
        }
        last_publish = Instant::now();
        progress_shared.update_matching_transfer(&progress_id, |transfer| {
            transfer.status = TransferStatus::Transferring;
            transfer.bytes_confirmed = bytes;
        });
    };

    let sources = sources.clone();
    send_transfer(
        &mut connection,
        manifest,
        &peer.identity_key,
        move |file_id| sources.get(&file_id).cloned(),
        &mut progress,
    )
    .await
    .map_err(|error| send_failure_message(&error))
}

/// A coarse label safe to write to disk.
///
/// `Display` on these errors embeds relative paths and transport detail, which
/// `docs/DIAGNOSTICS.md` forbids in the log, so never log the error itself.
fn transfer_error_kind(error: &nearo_transport::TransferError) -> &'static str {
    use nearo_transport::TransferError;
    match error {
        TransferError::Framing(_) => "framing",
        TransferError::Manifest(_) => "manifest",
        TransferError::Receiver(_) => "receiver",
        TransferError::Io(_) => "io",
        TransferError::UnsupportedProtocol => "unsupported_protocol",
        TransferError::SessionMismatch => "session_mismatch",
        TransferError::UnexpectedMessage(_) => "unexpected_message",
        TransferError::UntrustedSender => "untrusted_sender",
        TransferError::Declined => "declined",
        TransferError::Cancelled(_) => "cancelled",
        TransferError::UnknownFile => "unknown_file",
        TransferError::UnknownChunk => "unknown_chunk",
        TransferError::OversizedChunk(_) => "oversized_chunk",
        TransferError::SourceChanged(_) => "source_changed",
        TransferError::Incomplete => "incomplete",
        TransferError::RemoteVerificationFailed => "remote_verification_failed",
    }
}

fn transport_error_kind(error: &TransportError) -> &'static str {
    match error {
        TransportError::Unavailable(_) => "unavailable",
        TransportError::Timeout => "timeout",
        TransportError::IdentityMismatch => "identity_mismatch",
        TransportError::Io(_) => "io",
        TransportError::Other(_) => "other",
    }
}

fn send_failure_message(error: &nearo_transport::TransferError) -> String {
    use nearo_transport::TransferError;
    match error {
        TransferError::Declined => "ปลายทางปฏิเสธการรับไฟล์".to_owned(),
        TransferError::UntrustedSender => "อุปกรณ์ปลายทางไม่ตรงกับที่จับคู่ไว้".to_owned(),
        TransferError::SourceChanged(_) => "ไฟล์ต้นทางถูกแก้ไขระหว่างส่ง".to_owned(),
        TransferError::RemoteVerificationFailed => "ปลายทางตรวจสอบไฟล์ไม่ผ่าน".to_owned(),
        _ => "ส่งไฟล์ไม่สำเร็จ".to_owned(),
    }
}

/// The device pairing code both sides can compare out loud.
#[must_use]
pub fn peer_verification_code(identity_key: &str, certificate_sha256: &str) -> String {
    verification_code(identity_key, certificate_sha256)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_walk_keeps_structure_and_skips_symlinks() {
        let base = tempfile::tempdir().expect("base");
        let folder = base.path().join("Holiday");
        std::fs::create_dir_all(folder.join("2026/beach")).expect("tree");
        std::fs::write(folder.join("readme.txt"), b"top").expect("file");
        std::fs::write(folder.join("2026/beach/wave.jpg"), b"nested").expect("file");

        // A symlink out of the chosen folder must not be followed or sent.
        let outside = base.path().join("secret.txt");
        std::fs::write(&outside, b"not yours").expect("outside file");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, folder.join("link.txt")).expect("symlink");

        let jobs = collect_folder_files(std::slice::from_ref(&folder)).expect("walk");
        let mut names: Vec<String> = jobs
            .iter()
            .map(|(root, path)| {
                path.strip_prefix(root)
                    .expect("under root")
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        names.sort();

        assert_eq!(
            names,
            vec![
                "Holiday/2026/beach/wave.jpg".to_owned(),
                "Holiday/readme.txt".to_owned(),
            ],
            "the folder name and its structure must survive, and the symlink must not"
        );
        assert!(
            jobs.iter().all(|(root, _)| root == base.path()),
            "names are taken from the chosen folder's parent"
        );
    }

    #[test]
    fn a_trusted_peer_gets_a_budget_of_offers_per_window() {
        let mut rate = OfferRate::default();
        let key = "aa".repeat(32);

        for attempt in 0..MAX_OFFERS_PER_PEER {
            assert!(rate.admit(&key, true), "attempt {attempt} must be admitted");
        }
        assert!(!rate.admit(&key, true), "the budget must run out");
        // A different device has its own budget.
        assert!(rate.admit(&"bb".repeat(32), true));
    }

    #[test]
    fn quiet_peers_are_forgotten_instead_of_accumulating() {
        let mut rate = OfferRate::default();

        for peer in 0..50 {
            assert!(rate.admit(&format!("{peer:064}"), true));
        }
        assert_eq!(rate.per_peer.len(), 50);

        // Age every recorded attempt out of the window.
        for times in rate.per_peer.values_mut() {
            for at in times.iter_mut() {
                *at -= OFFER_RATE_WINDOW * 2;
            }
        }
        assert!(rate.admit(&"ff".repeat(32), true));
        assert_eq!(
            rate.per_peer.len(),
            1,
            "only the peer that just offered should remain"
        );
    }

    #[test]
    fn unknown_devices_share_one_small_budget() {
        let mut rate = OfferRate::default();

        for attempt in 0..MAX_OFFERS_FROM_UNKNOWN {
            assert!(
                rate.admit(&format!("{attempt:064}"), false),
                "attempt {attempt} must be admitted"
            );
        }
        assert!(
            !rate.admit(&"cc".repeat(32), false),
            "a fresh key must not reset the shared unknown budget"
        );
        // Trusted peers are unaffected by the unknown budget.
        assert!(rate.admit(&"dd".repeat(32), true));
    }
}
