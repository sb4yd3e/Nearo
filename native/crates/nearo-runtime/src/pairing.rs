//! Pairing material generation: signed bundle, QR image, and verification code.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use nearo_bridge::PairingState;
use nearo_protocol::{
    DeviceIdentity, PairingBundle, PairingCandidate, TransferRoute, encode_pairing_payload,
};
use nearo_transport::local_addresses;
use qrcode::{EcLevel, QrCode, render::svg};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::RuntimeError;

/// Pairing material is short lived: a bundle that leaks is useless afterwards.
pub const PAIRING_TTL_MS: u64 = 10 * 60 * 1000;
const MAX_CANDIDATES: usize = 16;

/// Builds the signed pairing bundle plus everything the UI shows for it.
pub fn build_pairing_state(
    identity: &DeviceIdentity,
    display_name: &str,
    certificate_der: &[u8],
    port: u16,
    now_unix_ms: u64,
) -> Result<PairingState, RuntimeError> {
    let bundle = PairingBundle::new(
        identity,
        display_name,
        now_unix_ms + PAIRING_TTL_MS,
        random_nonce(),
        certificate_der,
        candidates(port),
    )
    .map_err(|error| RuntimeError::Pairing(error.to_string()))?;
    let payload = encode_pairing_payload(&bundle, now_unix_ms)
        .map_err(|error| RuntimeError::Pairing(error.to_string()))?;

    Ok(PairingState {
        code: Some(verification_code(
            &bundle.device.identity_key,
            &bundle.certificate_sha256,
        )),
        expires_at: bundle.expires_at_unix_ms,
        qr_data_url: Some(qr_data_url(&payload)?),
        payload: Some(payload),
    })
}

/// Short code derived from the device key and its pinned certificate.
///
/// Both devices display the same value after pairing, so two people can confirm
/// out loud that they paired with each other and not with something in between.
#[must_use]
pub fn verification_code(identity_key: &str, certificate_sha256: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"nearo/v1/verification");
    hasher.update(identity_key.as_bytes());
    hasher.update(certificate_sha256.as_bytes());
    hex::encode(hasher.finalize())[..8].to_uppercase()
}

/// Stable mDNS instance name for a device key.
///
/// ponytail: stable across sessions, so anyone on the LAN can tell that the same
/// device came back. Rotate it from a shared pairing secret with trial matching
/// on the browsing side if LAN unlinkability becomes a requirement.
#[must_use]
pub fn discovery_id(identity_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"nearo/v1/discovery");
    hasher.update(identity_key.as_bytes());
    hex::encode(hasher.finalize())[..24].to_owned()
}

fn candidates(port: u16) -> Vec<PairingCandidate> {
    // IPv4 only: the listener binds 0.0.0.0 because a `[::]` socket refuses IPv4
    // on Windows, where IPV6_V6ONLY defaults on. Direct IPv6 is a Phase 3 route.
    let mut addresses: Vec<IpAddr> = local_addresses()
        .into_iter()
        .filter(IpAddr::is_ipv4)
        .collect();
    // Keep loopback last so two instances on one machine can pair for testing
    // without ever being preferred over a real LAN address.
    addresses.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    addresses
        .into_iter()
        .take(MAX_CANDIDATES)
        .enumerate()
        .map(|(index, address)| PairingCandidate {
            route: TransferRoute::LanQuic,
            address: SocketAddr::new(address, port),
            priority: u16::try_from(index).unwrap_or(u16::MAX),
        })
        .collect()
}

fn random_nonce() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn qr_data_url(payload: &str) -> Result<String, RuntimeError> {
    // Low error correction: the payload carries a certificate, and a screen is a
    // clean scanning surface, so capacity matters more than damage tolerance.
    let code = QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::L)
        .map_err(|error| RuntimeError::Pairing(error.to_string()))?;
    let svg = code
        .render::<svg::Color>()
        .min_dimensions(320, 320)
        .quiet_zone(true)
        .dark_color(svg::Color("#101312"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(format!(
        "data:image/svg+xml;base64,{}",
        STANDARD.encode(svg)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nearo_protocol::decode_pairing_payload;

    #[test]
    fn pairing_state_carries_a_decodable_signed_bundle() {
        let identity = DeviceIdentity::generate().expect("identity");
        let state =
            build_pairing_state(&identity, "Studio Mac", b"certificate bytes", 49_494, 1_000)
                .expect("pairing state");

        let payload = state.payload.expect("payload");
        assert!(payload.starts_with("nearo://pair/v1/"));
        let bundle = decode_pairing_payload(&payload, 1_000).expect("decode");
        assert_eq!(bundle.device.identity_key, identity.public_key_hex());
        assert_eq!(bundle.device.display_name, "Studio Mac");
        assert!(bundle.candidates.iter().all(|c| c.address.port() == 49_494));
        assert_eq!(state.expires_at, 1_000 + PAIRING_TTL_MS);
        assert!(
            state
                .qr_data_url
                .expect("qr")
                .starts_with("data:image/svg+xml;base64,")
        );
    }

    #[test]
    fn the_verification_code_changes_with_the_certificate() {
        let key = "aa".repeat(32);
        assert_ne!(
            verification_code(&key, &"bb".repeat(32)),
            verification_code(&key, &"cc".repeat(32))
        );
        assert_eq!(verification_code(&key, &"bb".repeat(32)).len(), 8);
    }

    #[test]
    fn the_discovery_id_is_advertisable() {
        let id = discovery_id(&"aa".repeat(32));
        assert_eq!(id.len(), 24);
        assert!(id.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    }
}
