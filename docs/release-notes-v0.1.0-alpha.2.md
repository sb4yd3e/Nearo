# Nearo v0.1.0-alpha.2

Installable alpha shell with Nearo's clean, minimal cross-platform app identity.

## Included

- New bidirectional-transfer logo and regenerated macOS, Windows, Android and iOS icon assets
- macOS Apple Silicon and Intel application bundles and DMGs
- Windows x64 NSIS installer
- Android ARM64 debug APK
- Flat minimal send/receive UI
- Typed Tauri command boundary backed by `nearo-bridge`
- Rust protocol, SHA-256/BLAKE3 integrity, route planning, mDNS and pinned QUIC foundation

## Important alpha limitations

This build intentionally disables transfer actions. The disk-backed sender/receiver, persistent device identity, trusted-peer store and platform permission flows are not complete. It does not simulate devices, pairing, progress or successful transfers.

- macOS builds are ad-hoc signed and not notarized.
- Windows builds are unsigned and may trigger SmartScreen.
- Android uses a debug certificate and is not suitable for Play Store distribution.
- Do not treat this pre-release as a production file-transfer application.
