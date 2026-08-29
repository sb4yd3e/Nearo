# Nearo v0.1.0-alpha.4

The first build where macOS and Windows actually transfer files. The engine that
landed in alpha.3 is now wired into the desktop shell, reviewed line by line, and
hardened.

## Transfers work on macOS and Windows

- Pair by scanning a QR or pasting the `nearo://pair/v1/...` link it encodes
- Discover paired devices on the LAN over mDNS, and connect over certificate-pinned QUIC
- Confirm every offer from a device you have not confirmed before, whatever the
  "ask before receiving" setting says
- Files land in `Downloads/Nearo` only after the complete SHA-256 matches the signed
  manifest; a colliding name becomes `name (2).ext` and never overwrites anything
- Cancel mid-transfer and send again: it resumes from the committed-chunk bitmap
- Revoke a pairing from settings, and compare the verification code both devices show
  while pairing

Android and iOS keep the fail-closed command surface until the mobile shells land, so
the networking crates never enter their cross-compiled dependency graph.

## Fixed in this release

- The QUIC listener bound `[::]`. Windows defaults `IPV6_V6ONLY` on, so that socket
  refuses IPv4 — the exact macOS ↔ Windows path this phase targets. Everything is
  IPv4 now; direct IPv6 is a later route.
- Transfer state updates are scoped to their session, so a rejected connection can no
  longer rewrite an unrelated transfer
- The single transfer slot is claimed under one lock, and released when the transfer ends
- Cancelling stops an active receive, not only a send, and keeps its `.part` staging
- The accept loop no longer spins once the endpoint closes, and bounds concurrent
  inbound connections
- Free-space check and manifest size caps before anything is staged
- Picked-file handles are bounded and released after a send

## Verified

- 60 tests in the Rust workspace, plus the shell's fail-closed test
- Two complete runtimes pair and transfer in process through the real bridge, covering
  decline, a closed pairing window, single-use pairing, cancel-and-resume over 64 MiB,
  and restart persistence
- Property tests over every network-facing decoder: arbitrary input, oversized declared
  lengths, truncation, and single-byte mutation of a signed pairing bundle
- An opt-in test confirms mDNS discovery on a real network interface

## Important alpha limitations

- Not run: a transfer between two physical machines, and the full platform matrix
- macOS builds are ad-hoc signed and not notarized; Windows builds are unsigned and may
  trigger SmartScreen; Android uses a debug certificate
- The device and QUIC private keys live in owner-only files, not Keychain or DPAPI
- No folder transfers, no pause control, no low-disk pausing mid-transfer, and no
  diagnostic logging
- No external security review has been done
- Do not treat this pre-release as a production file-transfer application
