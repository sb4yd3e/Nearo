# Production readiness

The mock/demo layer has been removed. The UI now fails closed when no native runtime is present, validates every state snapshot, accepts only opaque file handles, and never generates discovery results, pairing material, checksums, progress, or completion locally.

The macOS and Windows shells run the real transfer engine. Android and iOS keep the fail-closed command surface until the mobile shells land, so the networking crates never enter their cross-compiled dependency graph.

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
- Desktop runtime (`nearo-runtime`): persistent device and QUIC identity, trusted-peer store, QR/link pairing with a single-use pairing window, mDNS presence, offer prompts, and cancellation
- Tauri command and `nearo://state` event bridge backed by that runtime, with a native file picker
- No product mock device, static pairing token, random progress, fake speed, or simulated success path

## Blocking release gates

This codebase is not yet a distributable production app. Do not publish the static UI as a file-transfer product: browsers cannot provide the required mDNS, QUIC, secure file handles, or background lifecycle.

- Complete a two-machine macOS ↔ Windows run and an external review of the desktop runtime
- Add macOS Local Network and Windows Firewall permission onboarding
- Add folder transfers, a revoke UI for trusted devices, and a pause control
- Show the shared verification code on both devices during first pairing
- Add disk-quota reservation, low-disk pausing, and bounded concurrent chunk streams to the transfer session
- Move the device private key from its file-backed development store into Keychain, DPAPI, and Android Keystore, and add a trusted-peer store with revocation
- Add platform permission flows, code signing, notarization, signed updates, and crash-log redaction
- Complete two-device LAN, fault-injection, large-file, low-disk, resume, accessibility, and supported-OS test matrices
- Complete protocol fuzzing, threat modeling, and an external security review
- Build the Swift/Kotlin mobile shells and verify iOS/Android lifecycle constraints

Deployment should begin only after the relevant platform release gates above are green. A static web deploy is useful for visual review only and must keep all transfer actions disabled.

## Manual two-machine LAN check

The automated suite covers everything except physical networking. To run the real
thing, on two machines on the same LAN:

1. Install the build on both, or run `npm run tauri dev` from each checkout.
2. On the receiving machine, open **รับไฟล์**. Allow the local-network prompt.
3. On the sending machine, open **เชื่อมต่ออุปกรณ์**, then scan the QR or paste
   the copied `nearo://pair/v1/...` link.
4. Choose files, pick the paired device, and send.
5. The receiver confirms the offer; the file appears in `Downloads/Nearo` only
   after its SHA-256 matches.

Two instances on one machine work the same way: set `NEARO_DATA_DIR` and
`NEARO_DOWNLOAD_DIR` to different directories for each.
