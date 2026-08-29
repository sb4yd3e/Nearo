//! Durable device settings and the trusted-peer store.
//!
//! Both are plain JSON beside the device identity. Neither holds a secret: the
//! trust store keeps a peer's public key and its pinned certificate, which is
//! exactly what must survive a restart for an existing pairing to keep working.

use std::{
    fs,
    io::ErrorKind,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use nearo_protocol::PairingBundle;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub const SETTINGS_FILE: &str = "settings.json";
pub const TRUST_FILE: &str = "trusted-peers.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub name: String,
    pub discoverable: bool,
    pub require_acceptance: bool,
}

impl Settings {
    #[must_use]
    pub fn with_default_name(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            discoverable: true,
            require_acceptance: true,
        }
    }

    pub fn sanitized(mut self) -> Result<Self, StoreError> {
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() || self.name.chars().count() > 64 {
            return Err(StoreError::InvalidDeviceName);
        }
        // Keep the advertised name printable: it ends up in an mDNS TXT record.
        if self.name.chars().any(char::is_control) {
            return Err(StoreError::InvalidDeviceName);
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrustedPeer {
    pub device_id: Uuid,
    pub name: String,
    /// Lowercase hex Ed25519 public key confirmed during pairing.
    pub identity_key: String,
    /// SHA-256 of the peer's QUIC certificate; the transport pins this.
    pub certificate_sha256: String,
    pub certificate_der: Vec<u8>,
    /// Addresses last advertised by the peer, newest first.
    pub addresses: Vec<SocketAddr>,
    pub paired_at_unix_ms: u64,
}

impl TrustedPeer {
    pub fn from_bundle(bundle: &PairingBundle, now_unix_ms: u64) -> Result<Self, StoreError> {
        let certificate_der = bundle
            .certificate_der()
            .map_err(|_| StoreError::InvalidPairing)?;
        Ok(Self {
            device_id: bundle.device.id,
            name: bundle.device.display_name.trim().to_owned(),
            identity_key: bundle.device.identity_key.clone(),
            certificate_sha256: bundle.certificate_sha256.clone(),
            certificate_der,
            addresses: bundle
                .candidates
                .iter()
                .map(|candidate| candidate.address)
                .collect(),
            paired_at_unix_ms: now_unix_ms,
        })
    }
}

/// A JSON file holding every device this one has paired with.
#[derive(Debug)]
pub struct TrustStore {
    path: PathBuf,
    peers: Vec<TrustedPeer>,
}

impl TrustStore {
    pub fn load(path: PathBuf) -> Result<Self, StoreError> {
        let peers = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(StoreError::Io(error)),
        };
        Ok(Self { path, peers })
    }

    #[must_use]
    pub fn peers(&self) -> &[TrustedPeer] {
        &self.peers
    }

    #[must_use]
    pub fn find_by_device_id(&self, device_id: Uuid) -> Option<&TrustedPeer> {
        self.peers.iter().find(|peer| peer.device_id == device_id)
    }

    #[must_use]
    pub fn trusts_key(&self, identity_key: &str) -> bool {
        self.peers
            .iter()
            .any(|peer| peer.identity_key == identity_key)
    }

    #[must_use]
    pub fn find_by_key(&self, identity_key: &str) -> Option<&TrustedPeer> {
        self.peers
            .iter()
            .find(|peer| peer.identity_key == identity_key)
    }

    /// Adds or refreshes a peer.
    ///
    /// A peer that re-pairs may legitimately present a rotated certificate, but
    /// only under the same device key; a device id reused by a different key is
    /// rejected so a stale entry cannot be silently taken over.
    pub fn remember(&mut self, peer: TrustedPeer) -> Result<(), StoreError> {
        if self.peers.iter().any(|known| {
            known.device_id == peer.device_id && known.identity_key != peer.identity_key
        }) {
            return Err(StoreError::DeviceIdentityChanged);
        }
        match self
            .peers
            .iter_mut()
            .find(|known| known.identity_key == peer.identity_key)
        {
            Some(known) => *known = peer,
            None => self.peers.push(peer),
        }
        self.persist()
    }

    pub fn forget(&mut self, device_id: Uuid) -> Result<(), StoreError> {
        self.peers.retain(|peer| peer.device_id != device_id);
        self.persist()
    }

    fn persist(&self) -> Result<(), StoreError> {
        write_json(&self.path, &self.peers)
    }
}

pub fn load_settings(path: &Path, default_name: &str) -> Result<Settings, StoreError> {
    match fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<Settings>(&bytes) {
            Ok(settings) => settings.sanitized(),
            Err(_) => Ok(Settings::with_default_name(default_name)),
        },
        Err(error) if error.kind() == ErrorKind::NotFound => {
            Ok(Settings::with_default_name(default_name))
        }
        Err(error) => Err(StoreError::Io(error)),
    }
}

pub fn save_settings(path: &Path, settings: &Settings) -> Result<(), StoreError> {
    write_json(path, settings)
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), StoreError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(value)?;
    // Write beside the target and rename, so a crash cannot truncate the store.
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, &bytes)?;
    fs::rename(&temporary, path)?;
    Ok(())
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("storage error: {0}")]
    Io(#[from] std::io::Error),
    #[error("stored data could not be encoded: {0}")]
    Json(#[from] serde_json::Error),
    #[error("device name must be 1-64 printable characters")]
    InvalidDeviceName,
    #[error("pairing payload did not contain a usable certificate")]
    InvalidPairing,
    #[error("a different device key already claims that device id")]
    DeviceIdentityChanged,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip_and_reject_blank_names() {
        let directory = tempfile::tempdir().expect("directory");
        let path = directory.path().join(SETTINGS_FILE);

        let loaded = load_settings(&path, "Nearo").expect("defaults");
        assert_eq!(loaded, Settings::with_default_name("Nearo"));

        let changed = Settings {
            name: "  Studio Mac  ".into(),
            discoverable: false,
            require_acceptance: false,
        }
        .sanitized()
        .expect("sanitized");
        assert_eq!(changed.name, "Studio Mac");
        save_settings(&path, &changed).expect("save");
        assert_eq!(load_settings(&path, "Nearo").expect("reload"), changed);

        assert!(
            Settings {
                name: "   ".into(),
                discoverable: true,
                require_acceptance: true,
            }
            .sanitized()
            .is_err()
        );
    }

    fn peer(identity_key: &str, device_id: Uuid) -> TrustedPeer {
        TrustedPeer {
            device_id,
            name: "Peer".into(),
            identity_key: identity_key.to_owned(),
            certificate_sha256: "ab".repeat(32),
            certificate_der: vec![1, 2, 3],
            addresses: Vec::new(),
            paired_at_unix_ms: 1,
        }
    }

    #[test]
    fn trust_store_persists_and_refuses_a_hijacked_device_id() {
        let directory = tempfile::tempdir().expect("directory");
        let path = directory.path().join(TRUST_FILE);
        let device_id = Uuid::now_v7();

        let mut store = TrustStore::load(path.clone()).expect("load");
        store
            .remember(peer(&"aa".repeat(32), device_id))
            .expect("remember");
        assert!(store.trusts_key(&"aa".repeat(32)));

        let reloaded = TrustStore::load(path).expect("reload");
        assert_eq!(reloaded.peers().len(), 1);
        assert!(reloaded.find_by_device_id(device_id).is_some());

        let mut store = reloaded;
        assert!(matches!(
            store.remember(peer(&"bb".repeat(32), device_id)),
            Err(StoreError::DeviceIdentityChanged)
        ));
    }

    #[test]
    fn re_pairing_the_same_key_replaces_the_entry() {
        let directory = tempfile::tempdir().expect("directory");
        let mut store = TrustStore::load(directory.path().join(TRUST_FILE)).expect("load");
        let key = "cc".repeat(32);
        let device_id = Uuid::now_v7();

        store.remember(peer(&key, device_id)).expect("first");
        let mut rotated = peer(&key, device_id);
        rotated.certificate_sha256 = "dd".repeat(32);
        store.remember(rotated).expect("rotated certificate");

        assert_eq!(store.peers().len(), 1);
        assert_eq!(store.peers()[0].certificate_sha256, "dd".repeat(32));
    }
}
