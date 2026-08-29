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
- No product mock device, static pairing token, random progress, fake speed, or simulated success path

## Blocking release gates

This codebase is not yet a distributable production app. Do not publish the static UI as a file-transfer product: browsers cannot provide the required mDNS, QUIC, secure file handles, or background lifecycle.

- Replace the fail-closed alpha Tauri commands with an audited `nearo-bridge` transfer implementation
- Implement the disk-backed sender/receiver, resumable bitmap, quota checks, `.part` handling, and atomic finalization
- Persist signed device identities and trusted peers in platform key storage
- Add platform permission flows, code signing, notarization, signed updates, and crash-log redaction
- Complete two-device LAN, fault-injection, large-file, low-disk, resume, accessibility, and supported-OS test matrices
- Complete protocol fuzzing, threat modeling, and an external security review
- Build the Swift/Kotlin mobile shells and verify iOS/Android lifecycle constraints

Deployment should begin only after the relevant platform release gates above are green. A static web deploy is useful for visual review only and must keep all transfer actions disabled.
