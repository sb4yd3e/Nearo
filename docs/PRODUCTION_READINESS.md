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
- IPv4 listener and candidates, so a Windows peer is reachable (a `[::]` socket refuses IPv4 there)
- One transfer slot claimed atomically; cancelling releases it and keeps `.part` staging for a resume
- Bounded inbound connections, bounded file handles, free-space check, and manifest size caps
- Colliding destinations land as `name (2).ext`; a resume keeps the original name
- Revoke UI, and a verification code both users can compare at pairing time: the receiver shows it on its QR card, the sender shows the same value for that peer
- Property tests over `decode_control` and `decode_pairing_payload`, including single-byte mutation
- A rotating diagnostic log with an enforced redaction rule; see `docs/DIAGNOSTICS.md`
- Per-peer and unknown-device rate limits on incoming offers
- Abandoned `.part` staging swept at startup
- Folder transfers: the sender walks the chosen folder, skipping symlinks, and the
  receiver recreates the structure under the download directory
- Resume after a cancel, from the UI
- Receiver disk work runs on the blocking pool, and finalization verifies with a
  single SHA-256 pass instead of re-hashing every chunk
- No product mock device, static pairing token, random progress, fake speed, or simulated success path

## Blocking release gates

This codebase is not yet a distributable production app. Do not publish the static UI as a file-transfer product: browsers cannot provide the required mDNS, QUIC, secure file handles, or background lifecycle.

- Complete a two-machine macOS ↔ Windows run and an external review of the desktop runtime
- Automate the Windows Firewall rule; today the first launch shows the system prompt and
  the app explains the consequence of declining it
- Add a true streaming pause (today: cancel keeps the staging and "ส่งต่อจากเดิม" resumes it)
- Add low-disk pausing mid-transfer (free space is only checked before staging)
- Move the device and QUIC private keys into Keychain, DPAPI, and Android Keystore
- Add bounded concurrent chunk streams and batched fsyncs for throughput on fast links
  (today: one stream, chunks in order, two fsyncs per committed chunk)
- Rotate the mDNS discovery identifier; it is currently stable, so a device is
  recognisable across sessions on a LAN
- Move the device private key from its file-backed development store into Keychain, DPAPI, and Android Keystore, and add a trusted-peer store with revocation
- Add platform permission flows, code signing, notarization, signed updates, and crash-log redaction
- Complete two-device LAN, fault-injection, large-file, low-disk, resume, accessibility, and supported-OS test matrices
- Complete protocol fuzzing, threat modeling, and an external security review
- Build the Swift/Kotlin mobile shells and verify iOS/Android lifecycle constraints

Deployment should begin only after the relevant platform release gates above are green. A static web deploy is useful for visual review only and must keep all transfer actions disabled.

## What this release cannot do alone

These gates need something outside the repository and are listed so nobody mistakes
the current state for a shipped product:

| Gate | Blocked on |
|---|---|
| Code signing, notarization, signed updates | An Apple Developer ID and a Windows code-signing certificate |
| Two-machine and 4×4 platform matrix runs | Physical macOS, Windows, iOS, and Android devices |
| External security review and threat model sign-off | People outside this repository |
| iOS and Android transfer support | The Phase 2 Swift and Kotlin shells |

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
