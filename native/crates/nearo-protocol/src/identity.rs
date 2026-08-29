//! Persistent Ed25519 device identity and domain-separated signatures.
//!
//! The private key never leaves the native process. Platform release builds must
//! move `load_or_create` onto Keychain, DPAPI, or Android Keystore storage; the
//! file-backed store here is the portable development fallback.

use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use thiserror::Error;
use uuid::Uuid;

use crate::DeviceDescriptor;

/// Domain separator for a `PairingBundle` signature.
pub const DOMAIN_PAIRING_BUNDLE: &[u8] = b"nearo/v1/pairing-bundle";
/// Domain separator for a `TransferManifest` signature.
pub const DOMAIN_TRANSFER_MANIFEST: &[u8] = b"nearo/v1/transfer-manifest";

const SECRET_KEY_BYTES: usize = 32;

/// An Ed25519 signing identity bound to a stable device UUID.
pub struct DeviceIdentity {
    id: Uuid,
    signing_key: SigningKey,
}

impl DeviceIdentity {
    pub fn generate() -> Result<Self, IdentityError> {
        let mut secret = [0_u8; SECRET_KEY_BYTES];
        getrandom::fill(&mut secret).map_err(|_| IdentityError::RandomnessUnavailable)?;
        Ok(Self::from_secret_key(Uuid::now_v7(), secret))
    }

    #[must_use]
    pub fn from_secret_key(id: Uuid, secret: [u8; SECRET_KEY_BYTES]) -> Self {
        Self {
            id,
            signing_key: SigningKey::from_bytes(&secret),
        }
    }

    /// Loads the identity at `path`, creating and persisting a new one when absent.
    ///
    /// The file stores `<uuid>:<hex secret>` and is created with owner-only
    /// permissions on Unix.
    pub fn load_or_create(path: &Path) -> Result<Self, IdentityError> {
        match fs::read_to_string(path) {
            Ok(contents) => Self::parse(contents.trim()),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let identity = Self::generate()?;
                identity.persist(path)?;
                Ok(identity)
            }
            Err(error) => Err(IdentityError::Io(error)),
        }
    }

    fn parse(contents: &str) -> Result<Self, IdentityError> {
        let (id, secret_hex) = contents
            .split_once(':')
            .ok_or(IdentityError::CorruptIdentityFile)?;
        let id = Uuid::parse_str(id).map_err(|_| IdentityError::CorruptIdentityFile)?;
        let secret = decode_fixed::<SECRET_KEY_BYTES>(secret_hex)
            .map_err(|_| IdentityError::CorruptIdentityFile)?;
        Ok(Self::from_secret_key(id, secret))
    }

    fn persist(&self, path: &Path) -> Result<(), IdentityError> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)?;
        }
        let contents = format!("{}:{}", self.id, hex::encode(self.signing_key.to_bytes()));
        store_secret_file(path, contents.as_bytes())?;
        Ok(())
    }

    #[must_use]
    pub fn id(&self) -> Uuid {
        self.id
    }

    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    #[must_use]
    pub fn descriptor(&self, display_name: impl Into<String>) -> DeviceDescriptor {
        DeviceDescriptor {
            id: self.id,
            display_name: display_name.into(),
            identity_key: self.public_key_hex(),
        }
    }

    /// Signs `message` under `domain`. Signatures made for one domain never
    /// validate under another.
    #[must_use]
    pub fn sign(&self, domain: &[u8], message: &[u8]) -> String {
        hex::encode(
            self.signing_key
                .sign(&domain_separated(domain, message))
                .to_bytes(),
        )
    }
}

/// Verifies a hex Ed25519 signature produced by [`DeviceIdentity::sign`].
pub fn verify_signature(
    public_key_hex: &str,
    domain: &[u8],
    message: &[u8],
    signature_hex: &str,
) -> Result<(), IdentityError> {
    let key_bytes = decode_fixed::<32>(public_key_hex).map_err(|_| IdentityError::InvalidKey)?;
    let key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| IdentityError::InvalidKey)?;
    let signature_bytes =
        decode_fixed::<64>(signature_hex).map_err(|_| IdentityError::InvalidSignature)?;
    key.verify(
        &domain_separated(domain, message),
        &Signature::from_bytes(&signature_bytes),
    )
    .map_err(|_| IdentityError::InvalidSignature)
}

fn domain_separated(domain: &[u8], message: &[u8]) -> Vec<u8> {
    // Length-prefix the domain so no domain/message pair can be re-split.
    let mut bytes = Vec::with_capacity(2 + domain.len() + message.len());
    bytes.extend_from_slice(
        &u16::try_from(domain.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(message);
    bytes
}

fn decode_fixed<const N: usize>(value: &str) -> Result<[u8; N], ()> {
    if value.len() != N * 2 {
        return Err(());
    }
    let bytes = hex::decode(value).map_err(|_| ())?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| ())
}

/// Writes `contents` to `path` with owner-only permissions on Unix.
///
/// Used for anything that must never be world-readable: the device key and the
/// QUIC private key. A release build should move these into platform key storage.
#[cfg(unix)]
pub fn store_secret_file(path: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

/// Writes `contents` to `path` with owner-only permissions on Unix.
#[cfg(not(unix))]
pub fn store_secret_file(path: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
    // ponytail: Windows relies on the per-user app-data ACL here; a release build
    // must move this secret into DPAPI/Credential Manager.
    fs::write(path, contents)
}

/// Convenience path helper for shells that keep the identity beside their data.
#[must_use]
pub fn default_identity_path(data_directory: &Path) -> PathBuf {
    data_directory.join("device-identity.key")
}

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("secure randomness is unavailable")]
    RandomnessUnavailable,
    #[error("stored device identity is corrupt")]
    CorruptIdentityFile,
    #[error("invalid Ed25519 public key")]
    InvalidKey,
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("identity storage error: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_round_trips() {
        let identity = DeviceIdentity::generate().expect("identity");
        let signature = identity.sign(DOMAIN_PAIRING_BUNDLE, b"payload");

        assert!(
            verify_signature(
                &identity.public_key_hex(),
                DOMAIN_PAIRING_BUNDLE,
                b"payload",
                &signature,
            )
            .is_ok()
        );
    }

    #[test]
    fn signature_is_domain_separated_and_message_bound() {
        let identity = DeviceIdentity::generate().expect("identity");
        let signature = identity.sign(DOMAIN_PAIRING_BUNDLE, b"payload");
        let key = identity.public_key_hex();

        assert!(
            verify_signature(&key, DOMAIN_TRANSFER_MANIFEST, b"payload", &signature).is_err(),
            "a pairing signature must not validate as a manifest signature"
        );
        assert!(verify_signature(&key, DOMAIN_PAIRING_BUNDLE, b"tampered", &signature).is_err());
    }

    #[test]
    fn another_device_key_does_not_validate() {
        let signer = DeviceIdentity::generate().expect("identity");
        let attacker = DeviceIdentity::generate().expect("identity");
        let signature = signer.sign(DOMAIN_PAIRING_BUNDLE, b"payload");

        assert!(
            verify_signature(
                &attacker.public_key_hex(),
                DOMAIN_PAIRING_BUNDLE,
                b"payload",
                &signature,
            )
            .is_err()
        );
    }

    #[test]
    fn identity_persists_across_loads() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = default_identity_path(directory.path());

        let first = DeviceIdentity::load_or_create(&path).expect("create identity");
        let second = DeviceIdentity::load_or_create(&path).expect("load identity");

        assert_eq!(first.id(), second.id());
        assert_eq!(first.public_key_hex(), second.public_key_hex());
    }
}
