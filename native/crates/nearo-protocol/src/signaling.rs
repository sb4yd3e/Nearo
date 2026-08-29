use std::net::SocketAddr;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    DOMAIN_PAIRING_BUNDLE, DeviceDescriptor, DeviceIdentity, PROTOCOL_VERSION, TransferRoute,
    verify_signature,
};

const PAIRING_PREFIX: &str = "nearo://pair/v1/";
const MAX_PAIRING_PAYLOAD_BYTES: usize = 64 * 1024;
const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;
const MAX_CANDIDATES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalingMethod {
    Mdns,
    QrCode,
    Clipboard,
    DeepLink,
    RendezvousCode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingCandidate {
    pub route: TransferRoute,
    pub address: SocketAddr,
    pub priority: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingBundle {
    pub protocol_version: u16,
    pub device: DeviceDescriptor,
    pub expires_at_unix_ms: u64,
    pub nonce: String,
    pub certificate_der_base64: String,
    pub certificate_sha256: String,
    pub candidates: Vec<PairingCandidate>,
    /// Hex Ed25519 signature over every other field, made by `device.identity_key`.
    pub signature: String,
}

/// Field order fixes the signed byte sequence; never reorder without a protocol bump.
#[derive(Serialize)]
struct PairingSigningView<'a> {
    protocol_version: u16,
    device: &'a DeviceDescriptor,
    expires_at_unix_ms: u64,
    nonce: &'a str,
    certificate_sha256: &'a str,
    candidates: &'a [PairingCandidate],
}

impl PairingBundle {
    /// Builds a bundle signed by the local device identity.
    ///
    /// The certificate bytes are bound through `certificate_sha256`, which the
    /// signature covers and [`PairingBundle::validate_at`] re-derives.
    pub fn new(
        identity: &DeviceIdentity,
        display_name: impl Into<String>,
        expires_at_unix_ms: u64,
        nonce: String,
        certificate_der: &[u8],
        candidates: Vec<PairingCandidate>,
    ) -> Result<Self, PairingError> {
        let mut bundle = Self {
            protocol_version: PROTOCOL_VERSION,
            device: identity.descriptor(display_name),
            expires_at_unix_ms,
            nonce,
            certificate_der_base64: URL_SAFE_NO_PAD.encode(certificate_der),
            certificate_sha256: hex::encode(Sha256::digest(certificate_der)),
            candidates,
            signature: String::new(),
        };
        bundle.validate_structure(0, false)?;
        bundle.signature = identity.sign(DOMAIN_PAIRING_BUNDLE, &bundle.signed_bytes()?);
        Ok(bundle)
    }

    pub fn validate_at(&self, now_unix_ms: u64) -> Result<(), PairingError> {
        self.validate_structure(now_unix_ms, true)?;
        verify_signature(
            &self.device.identity_key,
            DOMAIN_PAIRING_BUNDLE,
            &self.signed_bytes()?,
            &self.signature,
        )
        .map_err(|_| PairingError::InvalidSignature)
    }

    fn signed_bytes(&self) -> Result<Vec<u8>, PairingError> {
        Ok(serde_json::to_vec(&PairingSigningView {
            protocol_version: self.protocol_version,
            device: &self.device,
            expires_at_unix_ms: self.expires_at_unix_ms,
            nonce: &self.nonce,
            certificate_sha256: &self.certificate_sha256,
            candidates: &self.candidates,
        })?)
    }

    pub fn certificate_der(&self) -> Result<Vec<u8>, PairingError> {
        let certificate = URL_SAFE_NO_PAD.decode(&self.certificate_der_base64)?;
        if certificate.is_empty() || certificate.len() > MAX_CERTIFICATE_BYTES {
            return Err(PairingError::InvalidCertificateSize(certificate.len()));
        }
        Ok(certificate)
    }

    fn validate_structure(&self, now_unix_ms: u64, check_expiry: bool) -> Result<(), PairingError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(PairingError::UnsupportedProtocol(self.protocol_version));
        }
        if check_expiry && self.expires_at_unix_ms <= now_unix_ms {
            return Err(PairingError::Expired);
        }
        if !(16..=128).contains(&self.nonce.len()) {
            return Err(PairingError::InvalidNonce);
        }
        if self.candidates.is_empty() || self.candidates.len() > MAX_CANDIDATES {
            return Err(PairingError::InvalidCandidateCount(self.candidates.len()));
        }
        let certificate = self.certificate_der()?;
        let actual_fingerprint = hex::encode(Sha256::digest(&certificate));
        if !constant_time_eq(
            actual_fingerprint.as_bytes(),
            self.certificate_sha256.as_bytes(),
        ) {
            return Err(PairingError::CertificateFingerprintMismatch);
        }
        Ok(())
    }
}

pub fn encode_pairing_payload(
    bundle: &PairingBundle,
    now_unix_ms: u64,
) -> Result<String, PairingError> {
    bundle.validate_at(now_unix_ms)?;
    let json = serde_json::to_vec(bundle)?;
    if json.len() > MAX_PAIRING_PAYLOAD_BYTES {
        return Err(PairingError::PayloadTooLarge(json.len()));
    }
    Ok(format!("{PAIRING_PREFIX}{}", URL_SAFE_NO_PAD.encode(json)))
}

pub fn decode_pairing_payload(
    payload: &str,
    now_unix_ms: u64,
) -> Result<PairingBundle, PairingError> {
    let encoded = payload
        .strip_prefix(PAIRING_PREFIX)
        .ok_or(PairingError::InvalidPrefix)?;
    if encoded.len() > MAX_PAIRING_PAYLOAD_BYTES * 2 {
        return Err(PairingError::PayloadTooLarge(encoded.len()));
    }
    let json = URL_SAFE_NO_PAD.decode(encoded)?;
    if json.len() > MAX_PAIRING_PAYLOAD_BYTES {
        return Err(PairingError::PayloadTooLarge(json.len()));
    }
    let bundle: PairingBundle = serde_json::from_slice(&json)?;
    bundle.validate_at(now_unix_ms)?;
    Ok(bundle)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

#[derive(Debug, Error)]
pub enum PairingError {
    #[error("pairing payload has an invalid prefix")]
    InvalidPrefix,
    #[error("pairing payload is too large: {0} bytes")]
    PayloadTooLarge(usize),
    #[error("unsupported protocol version {0}")]
    UnsupportedProtocol(u16),
    #[error("pairing payload has expired")]
    Expired,
    #[error("pairing nonce must contain between 16 and 128 characters")]
    InvalidNonce,
    #[error("invalid pairing candidate count: {0}")]
    InvalidCandidateCount(usize),
    #[error("invalid certificate size: {0} bytes")]
    InvalidCertificateSize(usize),
    #[error("certificate does not match its pinned SHA-256 fingerprint")]
    CertificateFingerprintMismatch,
    #[error("pairing bundle signature is not valid for the advertised device key")]
    InvalidSignature,
    #[error("invalid base64 in pairing payload: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("invalid JSON in pairing payload: {0}")]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle_signed_by(identity: &DeviceIdentity, expires_at: u64) -> PairingBundle {
        PairingBundle::new(
            identity,
            "Test device",
            expires_at,
            "0123456789abcdef".to_owned(),
            b"test certificate",
            vec![PairingCandidate {
                route: TransferRoute::LanQuic,
                address: "127.0.0.1:49494".parse().expect("address"),
                priority: 100,
            }],
        )
        .expect("bundle")
    }

    fn bundle(expires_at: u64) -> PairingBundle {
        bundle_signed_by(&DeviceIdentity::generate().expect("identity"), expires_at)
    }

    #[test]
    fn pairing_payload_round_trips() {
        let original = bundle(2_000);
        let encoded = encode_pairing_payload(&original, 1_000).expect("encode");
        let decoded = decode_pairing_payload(&encoded, 1_000).expect("decode");
        assert_eq!(decoded, original);
    }

    #[test]
    fn tampered_candidates_break_the_signature() {
        let mut tampered = bundle(2_000);
        tampered.candidates[0].address = "10.0.0.9:1".parse().expect("address");

        assert!(matches!(
            tampered.validate_at(1_000),
            Err(PairingError::InvalidSignature)
        ));
    }

    #[test]
    fn a_swapped_device_key_breaks_the_signature() {
        let mut forged = bundle(2_000);
        forged.device.identity_key = DeviceIdentity::generate()
            .expect("identity")
            .public_key_hex();

        assert!(matches!(
            forged.validate_at(1_000),
            Err(PairingError::InvalidSignature)
        ));
    }

    #[test]
    fn a_swapped_certificate_breaks_the_pin() {
        let mut swapped = bundle(2_000);
        swapped.certificate_der_base64 = URL_SAFE_NO_PAD.encode(b"attacker certificate");

        assert!(matches!(
            swapped.validate_at(1_000),
            Err(PairingError::CertificateFingerprintMismatch)
        ));
    }

    #[test]
    fn expired_pairing_payload_is_rejected() {
        let encoded = encode_pairing_payload(&bundle(2_000), 1_000).expect("encode");
        assert!(matches!(
            decode_pairing_payload(&encoded, 2_001),
            Err(PairingError::Expired)
        ));
    }
}
