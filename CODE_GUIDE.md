# Nearo — code map

A navigation map for developers and agents. Product rationale lives in
[`ARCHITECTURE.md`](ARCHITECTURE.md); the production plan and phase checklist live in
[`docs/HYBRID_TRANSPORT_PLAN.md`](docs/HYBRID_TRANSPORT_PLAN.md).

## Overview

A Rust networking core (`native/`) shared by every platform shell, consumed through one
typed bridge contract. The web assets are a native-shell UI only: with no bridge injected,
every transfer action stays disabled.

## UI shell (repository root)

| Path | Responsibility |
|---|---|
| `index.html` | Shell markup, CSP, tab and modal structure |
| `app.js` | Bridge client, state normalization, rendering, all UI events |
| `styles.css` | Flat minimal interface |
| `sw.js` | Same-origin asset cache |
| `manifest.webmanifest`, `icon.svg` | Installable-app metadata |
| `scripts/build-ui.mjs` | Copies the assets above into `dist/` (`npm run build:ui`) |

`app.js` accepts a runtime through `window.__NEARO_NATIVE__` or Tauri commands; the contract
is [`docs/NATIVE_BRIDGE.md`](docs/NATIVE_BRIDGE.md).

## Rust core — `native/` (Cargo workspace)

| Crate | Responsibility |
|---|---|
| `nearo-protocol` | Versioned control messages, manifests, hashing, pairing payloads, device identity |
| `nearo-core` | Route planning, transfer state machine, disk-backed receiver |
| `nearo-transport` | mDNS discovery, framing, pinned QUIC, route orchestration, transfer session |
| `nearo-bridge` | Serializable state/command boundary shared by every platform shell |

Key modules:

- `nearo-protocol/src/identity.rs` — Ed25519 device identity, persistence, domain-separated signatures
- `nearo-protocol/src/manifest.rs` — file/transfer manifests, path safety, chunk layout, manifest signature
- `nearo-protocol/src/hashing.rs` — streaming SHA-256 + per-chunk BLAKE3, source-change detection
- `nearo-protocol/src/signaling.rs` — signed `PairingBundle`, QR/manual payload encoding
- `nearo-protocol/src/wire.rs` — `ControlMessage` and length-prefixed control frames
- `nearo-core/src/receiver.rs` — `.part` staging, committed-chunk bitmap, atomic finalization
- `nearo-core/src/route.rs` / `session.rs` — route ranking policy and transfer lifecycle
- `nearo-transport/src/transfer.rs` — `send_transfer` / `receive_transfer` session driver
- `nearo-transport/src/quic.rs` — certificate-pinned QUIC listener and dial adapter
- `nearo-transport/src/orchestrator.rs` — concurrent probing, staggered racing, relay fallback

## App shell — `src-tauri/`

- `src/lib.rs` — Tauri command surface. Currently fail-closed: it reports an unavailable
  runtime instead of exposing an unaudited transfer path.
- `tauri.conf.json` — product name, version, window, CSP, bundle targets
- `capabilities/default.json` — Tauri permission set
- `gen/android/` — generated Android project

## Tests

- Unit tests live beside their modules (`#[cfg(test)]`)
- `native/crates/nearo-transport/tests/quic_transfer.rs` — end-to-end QUIC transfer and resume

## Build and release

- `npm run build:ui` → `dist/`
- `cargo test --workspace --manifest-path native/Cargo.toml`
- `cargo clippy --workspace --all-targets --manifest-path native/Cargo.toml -- -D warnings`
- `.github/workflows/release.yml` — runs the checks above, then builds macOS/Windows/Android
  artifacts for any pushed `v*` tag
- Release notes: `docs/release-notes-v<version>.md`
