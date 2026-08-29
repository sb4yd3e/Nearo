# Nearo v0.1.0-alpha.5

A design release on top of alpha.4. The transfer engine is unchanged.

## New app icon

The old mark was two counter-facing arrows in two colours. It held together at
512 px, but its thin strokes sat far apart with long arrowheads, so in a browser
tab, a menu bar, or a small dock the two rows blurred into each other and the
second colour read as noise.

The new mark is the brand letter cut as one solid shape on the same deep green
tile: nothing to lose when it scales down, and a letterform no other app can use.

- Regenerated every platform icon from the source SVG: desktop PNGs, `icon.icns`,
  `icon.ico`, the Windows tile set, the iOS AppIcon set, and the Android mipmaps
  including the adaptive foreground
- The in-app header now uses the same tile, so the mark on screen and the icon in
  the dock are one thing
- The two directions that were not chosen are kept in `docs/` as `icon-alt-*.svg`

## Everything from alpha.4 still applies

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
