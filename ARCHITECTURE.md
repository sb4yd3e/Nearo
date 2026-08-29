# Nearo — Product & Technical Architecture

The production hybrid-transport implementation plan and current Rust foundation are documented in [`docs/HYBRID_TRANSPORT_PLAN.md`](docs/HYBRID_TRANSPORT_PLAN.md) and [`native/`](native/).

Nearo is a cross-platform file-transfer app designed around three priorities: direct transfer, low resource usage, and explicit trust. The UI is a native-shell surface and never simulates discovery, pairing, progress, or successful transfer. Every platform shares one Rust networking core and implements the bridge in `docs/NATIVE_BRIDGE.md`.

## Product behavior

1. Open Nearo and appear to trusted devices on the same LAN.
2. Select files, then choose a recipient (or choose a recipient first).
3. The receiver sees the sender, filenames, total size, and a short authentication phrase before accepting.
4. Both peers negotiate the fastest safe path, transfer encrypted chunks, verify the final hash, and discard session keys.
5. For remote peers, either side can exchange a short-lived pairing payload by QR code, link, or six-character code.

## Recommended production stack

| Layer | Choice | Reason |
|---|---|---|
| Shared core | Rust | Low memory, native speed, strong cross-platform toolchain |
| Desktop | Tauri 2 | Small bundles; macOS and Windows from one UI codebase |
| Mobile | Kotlin/Swift shells over UniFFI | Reliable access to Wi-Fi Direct, background transfer, sharesheet and platform keychains |
| Local discovery | mDNS/DNS-SD + UDP broadcast fallback | Works without an account or central service |
| Transport | QUIC first; TCP/TLS fallback | Multiplexing, congestion control, resumable chunk streams |
| Remote NAT traversal | ICE (STUN, UDP hole punching) | Best practical success rate for direct internet paths |
| Identity | Ed25519 device key in Keychain/Keystore/DPAPI | Stable device identity without an account |
| Session crypto | Noise XX, X25519, ChaCha20-Poly1305 | Mutual authentication and forward-secret encryption |
| Integrity | SHA-256 full-file digest + BLAKE3 per chunk | Interoperable final verification and fast chunk recovery |

## Connection strategy

```text
Same LAN
  mDNS discovery → Noise handshake → QUIC direct → TCP/TLS fallback

Different networks
  QR/manual signaling → ICE candidates → direct UDP hole punch
                                  └── if blocked: user-configured relay
```

“No server” is fully achievable on a shared LAN and when signaling is exchanged out-of-band (for example, a QR code scanned in person). Across arbitrary internet networks, it is not technically possible to guarantee connectivity without at least a rendezvous/STUN service; symmetric NAT and restrictive firewalls may also require a relay. Nearo should keep this optional and transparent:

- Run public signaling that stores only encrypted, short-lived connection offers—not files.
- Let advanced users self-host a tiny rendezvous/relay service.
- Clearly label whether a transfer is `Direct`, `Direct via Internet`, or `Relayed`.
- Never silently relay user files.

## Transfer protocol

- Split each file into 1–4 MiB chunks, tuned after a short bandwidth probe.
- Open each source file once, compute its SHA-256 digest, and abort if its size or modification identity changes before transfer completes.
- Send an authenticated manifest containing names, sizes, MIME types, SHA-256 digests, chunk hashes, and relative paths before sending file bytes.
- Stream several chunks concurrently over QUIC, with backpressure.
- Persist only the manifest and received chunk bitmap for interruption recovery.
- Verify each BLAKE3 chunk immediately; request only damaged chunks again instead of restarting the whole transfer.
- Write received data to an app-owned `.part` file, compute SHA-256 again after all chunks arrive, and compare it in constant time with the authenticated manifest.
- Atomically rename the `.part` file to its final name only after the full-file digest matches. On mismatch, quarantine or remove the temporary file and report the failure.
- Write to an app-owned temporary directory, sanitize filenames, and prevent path traversal.
- Prefer zero-copy file APIs (`sendfile`/memory mapping where appropriate), but cap buffers on mobile.

Example manifest entry:

```json
{
  "file_id": "0191f3d8-6f1c-7b42-b548-0fdc38a87f50",
  "name": "project-assets.zip",
  "size": 132120576,
  "hash_algorithm": "sha-256",
  "hash": "9a16…64 hexadecimal characters…c30f",
  "chunk_algorithm": "blake3",
  "chunk_size": 4194304,
  "chunk_hashes": ["…"]
}
```

Do not use MD5 for this protocol. Although it can notice ordinary transmission errors, it is collision-broken and cannot protect a security-sensitive transfer. A checksum also needs an authenticated manifest: otherwise an attacker able to replace a file could replace its checksum at the same time.

## Security baseline

- User confirmation is required for unknown devices.
- Show a short authentication phrase on both devices during first pairing.
- Store trusted device public keys locally; allow revocation at any time.
- Rotate ephemeral session keys for every transfer and wipe them at completion.
- Hide device presence by default on public Wi-Fi; offer Contacts-only or 10-minute visibility.
- Do not log filenames, pairing secrets, IP addresses, or key material.
- Protect against zip bombs, invalid paths, resource exhaustion, replayed offers, and downgrade attacks.

## Platform constraints

- iOS cannot remain continuously discoverable in the background; use foreground sessions, Bonjour declarations, and the share extension.
- Android discovery/background transfers require Nearby Wi-Fi permissions and a foreground service for long jobs.
- Windows Defender Firewall and macOS Local Network Privacy prompts must be explained during onboarding.
- Browser-only PWAs cannot provide the required mDNS/QUIC/background access. The web assets in this repository are a platform-shell UI only; without an injected native bridge every transfer action remains disabled.

## Suggested delivery phases

1. LAN MVP: macOS + Windows, mDNS, Noise, QUIC, file/folder transfer and resume.
2. Mobile clients: iOS + Android sharesheet, foreground transfers, QR trust pairing.
3. Remote direct mode: WebRTC ICE-compatible candidate negotiation or libp2p hole punching with short-lived signaling.
4. Optional relay and self-host package, with a visible route indicator and quotas.
5. Security review, protocol fuzzing, signed updates, and reproducible release builds.
