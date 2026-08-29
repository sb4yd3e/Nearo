//! Background LAN presence: one thread owns the blocking mDNS daemon, advertises
//! this device when it is discoverable, and keeps a snapshot of nearby peers.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        mpsc::{self, Sender, TryRecvError},
    },
    thread,
    time::Duration,
};

use crate::{DiscoveryError, DiscoveryEvent, LanDiscovery};

const POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Called with the full peer snapshot whenever the nearby set changes.
pub type PeerListener = dyn Fn(Vec<DiscoveredPeer>) + Send + Sync;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPeer {
    /// Advertised instance name; Nearo derives it from the device identity key.
    pub discovery_id: String,
    pub display_name: String,
    pub addresses: Vec<SocketAddr>,
}

enum Command {
    Advertise {
        discovery_id: String,
        display_name: String,
        port: u16,
    },
    StopAdvertising,
    Shutdown,
}

/// Handle to the presence thread. Dropping it stops advertising and browsing.
pub struct LanPresence {
    commands: Sender<Command>,
    peers: Arc<Mutex<HashMap<String, DiscoveredPeer>>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl LanPresence {
    /// Starts browsing immediately. `on_change` fires whenever the peer set moves.
    pub fn start(on_change: Arc<PeerListener>) -> Result<Self, DiscoveryError> {
        let (commands, command_rx) = mpsc::channel();
        let peers: Arc<Mutex<HashMap<String, DiscoveredPeer>>> = Arc::default();
        let thread_peers = Arc::clone(&peers);

        // Fail fast if mDNS is unavailable rather than starting a doomed thread.
        let discovery = LanDiscovery::new()?;

        let worker = thread::Builder::new()
            .name("nearo-presence".to_owned())
            .spawn(move || run(discovery, &command_rx, &thread_peers, &on_change))
            .map_err(DiscoveryError::Thread)?;

        Ok(Self {
            commands,
            peers,
            worker: Some(worker),
        })
    }

    pub fn advertise(&self, discovery_id: String, display_name: String, port: u16) {
        let _ = self.commands.send(Command::Advertise {
            discovery_id,
            display_name,
            port,
        });
    }

    pub fn stop_advertising(&self) {
        let _ = self.commands.send(Command::StopAdvertising);
    }

    #[must_use]
    pub fn peers(&self) -> Vec<DiscoveredPeer> {
        self.peers
            .lock()
            .map(|peers| peers.values().cloned().collect())
            .unwrap_or_default()
    }
}

impl Drop for LanPresence {
    fn drop(&mut self) {
        let _ = self.commands.send(Command::Shutdown);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn run(
    mut discovery: LanDiscovery,
    commands: &mpsc::Receiver<Command>,
    peers: &Mutex<HashMap<String, DiscoveredPeer>>,
    on_change: &Arc<PeerListener>,
) {
    let Ok(browse) = discovery.browse() else {
        return;
    };

    loop {
        match commands.try_recv() {
            Ok(Command::Advertise {
                discovery_id,
                display_name,
                port,
            }) => {
                let _ = discovery.stop_advertising();
                let address = preferred_local_address();
                let host_name = format!("{discovery_id}.local.");
                let _ =
                    discovery.advertise(&discovery_id, &display_name, &host_name, address, port);
            }
            Ok(Command::StopAdvertising) => {
                let _ = discovery.stop_advertising();
            }
            Ok(Command::Shutdown) | Err(TryRecvError::Disconnected) => break,
            Err(TryRecvError::Empty) => {}
        }

        match LanDiscovery::recv_timeout(&browse, POLL_INTERVAL) {
            Ok(Some(DiscoveryEvent::Found(advertisement))) => {
                let entry = DiscoveredPeer {
                    discovery_id: advertisement.discovery_id.clone(),
                    display_name: advertisement.display_name.clone(),
                    addresses: advertisement
                        .addresses
                        .iter()
                        .map(|address| SocketAddr::new(*address, advertisement.port))
                        .collect(),
                };
                let snapshot = peers.lock().ok().and_then(|mut peers| {
                    let previous = peers.insert(entry.discovery_id.clone(), entry.clone());
                    (previous.as_ref() != Some(&entry))
                        .then(|| peers.values().cloned().collect::<Vec<_>>())
                });
                if let Some(snapshot) = snapshot {
                    on_change(snapshot);
                }
            }
            Ok(Some(DiscoveryEvent::Removed { fullname })) => {
                let snapshot = peers.lock().ok().and_then(|mut peers| {
                    let key = fullname
                        .split_once('.')
                        .map_or(fullname.clone(), |(instance, _)| instance.to_owned());
                    peers
                        .remove(&key)
                        .map(|_| peers.values().cloned().collect::<Vec<_>>())
                });
                if let Some(snapshot) = snapshot {
                    on_change(snapshot);
                }
            }
            Ok(None) => {}
            Err(DiscoveryError::Receive(mdns_sd::RecvTimeoutError::Disconnected)) => break,
            Err(_) => {}
        }
    }

    let _ = discovery.shutdown();
}

/// Non-loopback addresses this device can be reached on, IPv4 first.
#[must_use]
pub fn local_addresses() -> Vec<IpAddr> {
    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut addresses: Vec<IpAddr> = interfaces
        .into_iter()
        .filter(|interface| !interface.is_loopback())
        .map(|interface| interface.ip())
        .filter(|address| match address {
            // Link-local IPv6 needs a scope id the pairing payload cannot carry.
            IpAddr::V6(value) => !value.is_unicast_link_local(),
            IpAddr::V4(_) => true,
        })
        .collect();
    addresses.sort_by_key(|address| u8::from(address.is_ipv6()));
    addresses
}

fn preferred_local_address() -> IpAddr {
    local_addresses()
        .into_iter()
        .next()
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
}
