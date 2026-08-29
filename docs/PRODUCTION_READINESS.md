# Production readiness

The mock/demo layer has been removed. The UI now fails closed when no native runtime is present, validates every state snapshot, accepts only opaque file handles, and never generates discovery results, pairing material, checksums, progress, or completion locally.

## Completed in this repository

- Strict CSP, same-origin service-worker caching, bounded state normalization, and escaped dynamic content
- Native-only file picking and streaming SHA-256 manifest requirement
- Native-only discovery, pairing, QR generation, offer decisions, transfer progress, cancellation, and settings
- Typed Rust bridge DTOs and trait with opaque-handle validation
- Tauri macOS/Windows shell, Android project, reproducible UI build, and tagged GitHub pre-release pipeline
- Streaming SHA-256 plus BLAKE3 chunk verification
- Path traversal and frame-size validation
- mDNS discovery wrapper, certificate-pinned QUIC, route policy, and transfer state machine
- Persistent Ed25519 device identity with domain-separated signatures over the pairing bundle and transfer manifest
- Disk-backed receiver: `.part` staging, a durable committed-chunk bitmap, per-chunk BLAKE3 verification, and atomic rename only after the complete SHA-256 matches
- Chunk sender/receiver session with resume over a certificate-pinned QUIC loopback harness
- No product mock device, static pairing token, random progress, fake speed, or simulated success path

## Blocking release gates

This codebase is not yet a distributable production app. Do not publish the static UI as a file-transfer product: browsers cannot provide the required mDNS, QUIC, secure file handles, or background lifecycle.

- Replace the fail-closed alpha Tauri commands with an audited `nearo-bridge` transfer implementation
- Add disk-quota reservation, low-disk pausing, and bounded concurrent chunk streams to the transfer session
- Move the device private key from its file-backed development store into Keychain, DPAPI, and Android Keystore, and add a trusted-peer store with revocation
- Add platform permission flows, code signing, notarization, signed updates, and crash-log redaction
- Complete two-device LAN, fault-injection, large-file, low-disk, resume, accessibility, and supported-OS test matrices
- Complete protocol fuzzing, threat modeling, and an external security review
- Build the Swift/Kotlin mobile shells and verify iOS/Android lifecycle constraints

Deployment should begin only after the relevant platform release gates above are green. A static web deploy is useful for visual review only and must keep all transfer actions disabled.
