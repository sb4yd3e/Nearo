# Nearo v0.1.0-alpha.6

Fixes the app icon. Every earlier build shipped without one.

## The desktop app had no icon at all

`bundle.icon` in `tauri.conf.json` was never set, and its default is an empty list.
The icon files under `src-tauri/icons/` were generated and committed, but nothing
referenced them, so the bundler embedded none of them. macOS showed the generic
application placeholder and Windows had no executable icon — from alpha.1 onward.
Android was unaffected, because its manifest points at `@mipmap/ic_launcher`
directly rather than going through the bundler.

This build declares the icon set, so the N monogram from alpha.5 now reaches the
Dock, Finder, the Windows taskbar, and the installer.

Verified by building the macOS bundle and checking `Contents/Resources/icon.icns`
and `CFBundleIconFile` in the built app, rather than trusting the config.

## Also confirmed in the built bundle

The macOS `Info.plist` merge works: `NSLocalNetworkUsageDescription` and the
`_nearo._udp` Bonjour service declaration are present, so the system prompts for
local network access with a real explanation instead of failing discovery silently.

## Everything from alpha.5 still applies

macOS and Windows transfer files: QR or link pairing, mDNS discovery,
certificate-pinned QUIC, confirmation for any device you have not confirmed
before, and publication only after the complete SHA-256 matches the signed
manifest. Android and iOS keep the fail-closed command surface.

## Important alpha limitations

- Not run: a transfer between two physical machines, and the full platform matrix
- macOS builds are ad-hoc signed and not notarized; Windows builds are unsigned and
  may trigger SmartScreen; Android uses a debug certificate
- The device and QUIC private keys live in owner-only files, not Keychain or DPAPI
- No folder transfers, no pause control, and no diagnostic logging
- No external security review has been done
- Do not treat this pre-release as a production file-transfer application
