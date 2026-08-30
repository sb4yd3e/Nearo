# Nearo Hybrid Transport — Implementation Plan

เอกสารนี้เป็นแผน production สำหรับ Nearo โดยใช้แนวคิด **one protocol, many transports**: การจับคู่, manifest, checksum, resume และ transfer state machine เป็นชุดเดียวกัน ส่วนวิธีส่งข้อมูลเป็น adapter ที่เปลี่ยนได้ตามเครือข่ายและแพลตฟอร์ม

## 1. Product invariants

กฎเหล่านี้ห้าม transport adapter ละเมิด:

1. ไฟล์ต้องเข้ารหัสและยืนยันตัวตนแบบ end-to-end ทุกเส้นทาง รวมถึง relay
2. ไม่บันทึกไฟล์ปลายทางก่อน SHA-256 ทั้งไฟล์ตรงกับ authenticated manifest
3. ผู้ใช้ต้องเห็นว่าเส้นทางเป็น `Direct` หรือ `Relayed`
4. อุปกรณ์ที่ไม่เคยเชื่อถือต้องได้รับการยืนยัน fingerprint/คำยืนยันสั้นก่อนส่ง
5. Relay เป็น fallback ที่ผู้ใช้ปิดได้ และห้ามเปิดใช้อย่างเงียบ ๆ
6. การย้ายเส้นทางต้องเกิดที่ขอบ chunk และใช้ session/file/chunk identity เดิม
7. ข้อมูล discovery ห้ามถูกใช้เป็นหลักฐานยืนยันตัวตนโดยลำพัง

## 2. Architecture

```text
                     UI / Tauri / Mobile shells
                              │
                       Nearo application API
                              │
            ┌─────────────────┴──────────────────┐
            │                                    │
       SessionMachine                       RoutePlanner
            │                                    │
     manifest / resume             probe, rank, race, migrate
            │                                    │
            └─────────────────┬──────────────────┘
                              │
                    TransportAdapter contract
                              │
       ┌──────────────┬───────┼──────────┬──────────────┐
       │              │       │          │              │
   LAN QUIC      P2P Wi-Fi  IPv6/ICE   WebRTC       Relay QUIC
       │              │       │          │              │
       └──────────────┴───────┴──────────┴──────────────┘
                              │
                 authenticated control + chunks
```

Rust shared core lives in `native/`:

- `nearo-protocol`: versioned messages, manifest, QR pairing payload and integrity checks
- `nearo-core`: route policy and transfer state machine
- `nearo-transport`: mDNS, framing, QUIC and hybrid connection orchestration
- `nearo-bridge`: typed state and command boundary for every platform shell

## 3. Planes and server dependency

| Plane | Purpose | Serverless option | Hosted option |
|---|---|---|---|
| Discovery | Find nearby peer | mDNS, BLE discovery | Rendezvous lookup |
| Signaling | Exchange candidates and keys | QR, clipboard, local link | Expiring six-character code |
| Connectivity | Create direct path | LAN, Wi-Fi Direct, IPv6, hole punching | STUN assists address discovery |
| Data | Transfer encrypted chunks | QUIC/WebRTC direct | TURN/QUIC relay fallback |

A six-character remote code cannot be fully serverless: some rendezvous service must temporarily map the code to an encrypted offer. QR/manual payload is the strict no-server mode.

## 4. Route catalogue and default ranking

| Rank | Route | Discovery/signaling | Data path | Default use |
|---:|---|---|---|---|
| 1 | LAN QUIC | mDNS/DNS-SD | Direct UDP/QUIC | Same LAN; fastest general path |
| 2 | Peer-to-peer Wi-Fi | Platform radio API + QR confirmation | Direct Wi-Fi | Nearby without shared router |
| 3 | Direct IPv6 QUIC | Manual/rendezvous candidates | Direct IPv6 | Remote peers with global IPv6 |
| 4 | Internet QUIC | ICE-style candidates | UDP hole punched QUIC | Native remote clients |
| 5 | WebRTC DataChannel | SDP/ICE | Direct SCTP/DTLS when possible | Browser compatibility and remote fallback |
| 6 | Relay QUIC | Rendezvous | E2E encrypted through relay | Restrictive NAT/firewall only |

Ranking is contextual, not fixed. Inputs include reachability, RTT, estimated throughput, metered status, battery saver, user action and relay policy. Direct attempts are staggered by 150 ms; relay waits at least 750 ms so it cannot beat a viable direct path merely because its handshake is quicker.

## 5. Connection orchestration

```text
Discover / decode pairing bundle
              │
Authenticate device identity and certificate fingerprint
              │
Gather local, LAN, IPv6, STUN and platform-radio candidates
              │
Probe eligible adapters concurrently (bounded timeout)
              │
Rank candidates under current user/network policy
              │
Race direct routes with short stagger
              │
Start relay only after fallback delay
              │
Select first authenticated viable path
              │
Continue probing and migrate at chunk boundary if a better direct path appears
```

Route migration requirements:

- The receiver acknowledges committed chunk indexes, not arbitrary byte offsets.
- The sender pauses new chunks, snapshots acknowledged chunks, opens the new route, sends `ResumeRequest`, then continues missing chunks.
- Duplicate chunks are safe: receiver verifies BLAKE3 and writes by `(file_id, chunk_index)`.
- The old route remains available until the new route has acknowledged one chunk.

## 6. Pairing and device identity

### First contact

1. Generate an Ed25519 device identity and store it in Keychain, Keystore or DPAPI-backed storage.
2. Generate/rotate the QUIC certificate and bind its SHA-256 fingerprint to the device identity.
3. Exchange a short-lived `PairingBundle` by QR, clipboard, deep link or rendezvous.
4. Verify bundle expiry, nonce, protocol version, certificate fingerprint and signature.
5. Display a short authentication phrase derived from both public keys.
   Implemented one way today: the receiver shows a code derived from its own device
   key and certificate, and the sender shows the same value for that peer once it has
   scanned the QR. A phrase derived from *both* keys still needs the sender's identity
   to reach the receiver before the offer.
6. Persist trust only after both users confirm.

The current foundation persists an Ed25519 device identity, signs the `PairingBundle`
and `TransferManifest` under separate domain separators, and validates bundle expiry,
certificate fingerprint and signature before any address or key is trusted. Moving the
private key into Keychain/Keystore/DPAPI and adding trust-store revocation are the next
security milestones.

### Returning peers

- Resolve the stored device ID to fresh candidates.
- Require a challenge signature using the stored public key.
- Reject certificate rotation unless the new certificate is signed by the trusted device identity.
- Allow users to forget/revoke a device locally.

## 7. Transfer protocol

### Control channel

Length-prefixed, bounded control messages:

```text
Hello → Offer(manifest) → Decision
      → ChunkReady + chunk bytes
      → Complete → Verification
      ↘ ResumeRequest / Cancel
```

Limits currently enforced:

- Control frame: 8 MiB maximum
- Chunk frame: 16 MiB maximum
- Default chunk: 4 MiB
- QR/manual pairing payload: 64 KiB maximum
- Candidate count: 32 maximum

### Integrity pipeline

1. Open the source once and record file identity.
2. Calculate SHA-256 for the complete file and BLAKE3 for each chunk.
3. Abort if the source changes while hashing/sending.
4. Authenticate and send the manifest before file bytes.
5. Receiver sanitizes paths, reserves quota and writes only into an app-owned `.part` location.
6. Verify BLAKE3 before marking each chunk committed.
7. Request only missing/damaged chunks during resume.
8. Calculate SHA-256 after all chunks arrive.
9. Atomically rename `.part` only when the complete digest matches.

## 8. Platform adapter matrix

| Capability | macOS | Windows | iOS | Android |
|---|---|---|---|---|
| LAN mDNS + QUIC | Rust/Network.framework permission bridge | Rust + Firewall rule UX | Rust + Local Network permission | Rust + Nearby Wi-Fi permission |
| P2P Wi-Fi | Network.framework `includePeerToPeer` | WinRT Wi-Fi Direct | Network.framework/Multipeer bridge | `WifiP2pManager`/Wi-Fi Aware |
| WebRTC | Native WebRTC adapter | Native WebRTC adapter | WebRTC native framework | WebRTC native library |
| Background receive | Login item/daemon opt-in | Startup/background task opt-in | Foreground/share extension limits | Foreground service |
| Secret storage | Keychain | DPAPI/Credential Locker | Keychain/Secure Enclave where applicable | Android Keystore |

Platform radio adapters must return a normal `ConnectedPeer`; upper layers must not know whether the bytes come from Wi-Fi Direct, QUIC or WebRTC.

## 9. Relay and rendezvous design

Rendezvous service stores only:

- opaque encrypted offer blobs
- random single-use lookup token
- expiry timestamp (target: 5 minutes)
- bounded abuse/rate-limit metadata

It must not receive filenames, manifests in plaintext or long-term device keys. Delete offers after first successful retrieval or expiry.

Relay service requirements:

- Blind routing by ephemeral session ID
- End-to-end payload encryption terminates only on peers
- Explicit UI label and per-transfer opt-out
- Bandwidth/size limits and backpressure
- Self-hostable configuration
- No TLS termination claim should be confused with end-to-end identity verification

## 10. Failure, retry and resume

| Failure | Behavior |
|---|---|
| mDNS unavailable | Show QR/manual pairing immediately |
| QUIC/UDP blocked | Try WebRTC TCP candidates, then relay if allowed |
| Network changes | Re-gather candidates and migrate at a chunk boundary |
| App killed | Recover manifest + committed bitmap; never trust partial chunk |
| Source changes | Cancel with `SourceChanged`; require a new manifest |
| Chunk mismatch | Discard/rewrite that chunk and retry with a bounded count |
| Full SHA-256 mismatch | Quarantine/delete `.part`; never publish final file |
| Disk full | Pause, tell receiver required bytes, retain resumable state |
| Peer identity mismatch | Fail closed and require a new user-confirmed pairing |

## 11. Privacy and abuse controls

- Nearby visibility defaults to Contacts/Trusted or a ten-minute window.
- Do not advertise filenames, OS username or stable identity key in mDNS TXT records.
- Use a rotating discovery identifier derived from the trusted identity.
- Rate-limit offers, pairing attempts and invalid chunks.
- Require receiver acceptance before allocating large files.
- Sanitize Unicode filenames and prevent absolute/parent/symlink path traversal.
- Apply maximum file count, total-byte and decompression limits.
- Redact filenames, IP addresses, pairing payloads and keys from logs.

## 12. Delivery phases and acceptance criteria

### Phase 0 — Protocol foundation (started)

- [x] Rust workspace and crate boundaries
- [x] Versioned manifest/control messages
- [x] Streaming SHA-256 + per-chunk BLAKE3
- [x] Path traversal and frame-size validation
- [x] Transfer state machine; completion impossible before verification
- [x] Route ranking and direct-first relay fallback
- [x] QR/manual pairing payload with expiry and certificate fingerprint validation
- [x] mDNS advertise/browse wrapper
- [x] Certificate-pinned QUIC loopback connection
- [x] Transport-independent control/chunk framing
- [x] Persistent Ed25519 identity and signed pairing bundles
- [x] Disk-backed receiver, resumable bitmap and atomic finalization
- [x] Chunk sender/receiver session over the framed transport
- [ ] Multi-gigabyte and constant-memory profiling on physical hardware

Exit criterion: two native integration harnesses transfer a multi-gigabyte file over loopback/LAN with constant memory, resume after termination, and produce matching SHA-256.

Current evidence: `native/crates/nearo-transport/tests/quic_transfer.rs` transfers an
8 MiB file over a certificate-pinned QUIC loopback connection, drops the connection
mid-transfer, resumes from the committed-chunk bitmap on a fresh connection, and
verifies the published file byte for byte. Multi-gigabyte volume and memory-ceiling
measurements are still outstanding.

### Phase 1 — Desktop LAN MVP

- [x] Tauri 2 shell and command/event bridge backed by `nearo-runtime`
- [x] Persistent device and QUIC identity, so pairings survive a restart
- [x] Trusted-device store, pairing window, and confirmation for unknown devices
- [x] Cancel, resume, and atomic finalization
- [x] Cancel keeps `.part` staging so the next send resumes from the bitmap
- [x] Revoke UI for a trusted device, showing the code that peer displayed while pairing
- [x] Free-space check before a transfer is staged
- [x] macOS Local Network usage description and Bonjour service declaration
- [x] Folder manifest and safe directory creation
- [x] Resume from the UI after a cancel
- [ ] A true streaming pause that holds the connection open
- [ ] Windows Firewall rule onboarding beyond the system prompt
- [ ] Two-machine macOS ↔ Windows discovery and transfer run

Exit criterion: macOS ↔ Windows transfers files/folders on LAN with no internet and survives app restart.

Current evidence: `native/crates/nearo-runtime/tests/lan_transfer.rs` runs two
complete runtimes in one process through the real bridge — signed pairing, trust
store, pinned QUIC, the offer prompt, and verified disk-backed delivery — and
covers decline, a closed pairing window, single-use pairing, and restart
persistence. An opt-in test (`cargo test -p nearo-runtime -- --ignored`) confirms
mDNS discovery on a real network interface. The macOS ↔ Windows run on two
physical machines is still outstanding; see the manual procedure in
`docs/PRODUCTION_READINESS.md`.

### Phase 2 — Mobile local transport

- [ ] UniFFI bridge around protocol/core
- [ ] iOS share extension and foreground receive session
- [ ] Android sharesheet and foreground transfer service
- [ ] Android Wi-Fi Direct/Aware adapter
- [ ] Apple peer-to-peer Wi-Fi adapter
- [ ] QR scanner and cross-platform authentication phrase

Exit criterion: every pair in the 4×4 platform matrix can transfer locally, with documented background limitations.

### Phase 3 — Remote direct transport

- [ ] Candidate model for local/IPv6/server-reflexive endpoints
- [ ] STUN and UDP hole-punch coordinator
- [ ] WebRTC DataChannel adapter
- [ ] Optional encrypted rendezvous service for short codes
- [ ] Network-change re-gather and route migration

Exit criterion: remote direct succeeds on representative home, mobile, CGNAT and enterprise networks whenever a direct path exists; files never pass through signaling/STUN.

### Phase 4 — Relay fallback

- [ ] Blind QUIC/WebSocket relay protocol
- [ ] Self-hosted container and configuration
- [ ] Explicit route UI, quotas and opt-out
- [ ] Relay-to-direct upgrade during active transfer

Exit criterion: restricted networks connect when relay is allowed, while packet capture confirms payload remains end-to-end encrypted.

### Phase 5 — Hardening and release

- [x] Property tests over every network-facing decoder (arbitrary and mutated input)
- [ ] Continuous fuzzing and a malformed-manifest corpus
- [ ] Threat-model review and external security audit
- [ ] Large-file, low-disk, network-roaming and power-loss tests
- [ ] Signed/reproducible builds and secure updater
- [ ] Interop test farm for supported OS versions
- [ ] Accessibility, localization and permission-denial UX

Exit criterion: no unresolved critical/high security finding and all release compatibility/performance gates pass.

## 13. Test strategy

- Unit: path validation, hashing, chunk mismatch, frame bounds, state transitions and route policy
- Loopback integration: pinned QUIC handshake and bidirectional framed messages
- LAN integration: two physical devices, IPv4/IPv6, guest isolation and firewall prompts
- Fault injection: truncate/duplicate/reorder/corrupt chunks, disconnect every chunk boundary
- NAT matrix: full-cone, restricted, symmetric, double NAT, CGNAT, UDP-blocked and proxy-only
- Performance: 1 KiB to 100+ GiB, many small files, thermal throttling and background limits
- Security: spoofed mDNS, replayed pairing bundle, certificate mismatch, path traversal and resource exhaustion

## 14. Immediate next implementation slice

1. ~~Add persistent Ed25519 identity and sign `PairingBundle`/`TransferManifest`.~~ Done.
2. ~~Implement disk-backed `TransferReceiver` with `.part` staging and atomic rename.~~ Done; quota reservation is still outstanding.
3. ~~Implement the file sender over the framed QUIC transport.~~ Done on a single bidirectional stream; bounded concurrent uni-streams are still outstanding.
4. ~~Implement the `nearo-bridge` trait in the macOS/Windows desktop shell.~~ Done
   in `native/crates/nearo-runtime`, wired through `src-tauri`. Android and iOS
   keep the fail-closed command surface until Phase 2.
5. Run the first two-machine macOS LAN transfer through the real UI bridge.
   Outstanding: needs two physical machines.

The next slice is platform permission onboarding (macOS Local Network, Windows
Firewall), folder transfers, and the revoke UI.
