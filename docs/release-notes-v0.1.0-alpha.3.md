# Nearo v0.1.0-alpha.3

Protocol foundation release: signed device identity and a real, resumable transfer engine in the Rust core.

## Included

- Persistent Ed25519 device identity with an owner-only file store and domain-separated signatures
- Signed `PairingBundle` and `TransferManifest`; a tampered bundle, a swapped device key, or a swapped certificate now fails validation
- Disk-backed receiver: `.part` staging, a durable committed-chunk bitmap, per-chunk BLAKE3 verification, and atomic rename only after the complete SHA-256 matches
- Transfer session over the framed transport (`Hello → Offer → Decision → ResumeRequest → chunks → Complete → Verification`) with graceful stream close
- End-to-end tests over a certificate-pinned QUIC loopback connection, including resume after a mid-transfer disconnect
- Route orchestration fix: the overall connection budget now covers the stagger and relay-fallback delays instead of cancelling a viable late route
- UI fix: an expired pairing bundle stops being displayed instead of counting down to zero while still showing its QR
- macOS Apple Silicon and Intel application bundles and DMGs, Windows x64 NSIS installer, Android ARM64 debug APK

## Important alpha limitations

This build still intentionally disables transfer actions in the shipped shell. The new engine lives in `native/` and is not yet wired into the Tauri commands; the UI continues to fail closed and does not simulate devices, pairing, progress, or successful transfers.

- The desktop `nearo-bridge` implementation and the first two-machine LAN transfer are not done
- The device private key is stored in an owner-only file, not yet in Keychain, DPAPI, or Android Keystore
- No trusted-peer store, revocation, disk-quota reservation, or low-disk pausing
- Verified on an 8 MiB loopback transfer; multi-gigabyte and constant-memory profiling are outstanding
- macOS builds are ad-hoc signed and not notarized; Windows builds are unsigned; Android uses a debug certificate
- Do not treat this pre-release as a production file-transfer application
