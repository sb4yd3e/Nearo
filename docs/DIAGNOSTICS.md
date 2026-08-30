# Diagnostics

Nearo writes one rotating log so a failure can be explained after the fact. It is a
support tool, not telemetry: nothing leaves the machine, and nothing in it identifies
what was transferred.

## Where it is

`<app data>/logs/nearo.<date>.log`, rotated daily, five files kept.

- macOS: `~/Library/Application Support/app.nearo.desktop/logs/`
- Windows: `%APPDATA%\app.nearo.desktop\logs\`
- With `NEARO_DATA_DIR` set, under that directory instead

Raise the level while reproducing a problem:

```sh
NEARO_LOG=nearo_runtime=debug,nearo_transport=debug open -a Nearo
```

The default is `nearo_runtime=info,nearo_transport=warn,nearo_app_lib=info`.

## What may be logged

Opaque identifiers and shapes, which are meaningless outside this device:

- Device and session UUIDs, and the local listening port
- Counts and sizes: file count, byte totals, chunk indexes, candidate count
- Lifecycle facts: started, paired, offer accepted or declined, transfer completed,
  cancelled or failed
- Error **kinds** as fixed labels — `source_changed`, `identity_mismatch`,
  `remote_verification_failed`

## What must never be logged

This is the rule that makes the file safe to attach to a bug report:

- File names, relative paths, or any absolute path
- IP addresses, host names, or mDNS instance names
- Device public keys, certificates, certificate fingerprints
- Pairing payloads, links, nonces, or verification codes
- File contents or chunk bytes

`Display` on `TransferError`, `ReceiverError`, and `TransportError` embeds relative
paths and transport detail, so **never log the error itself**. Log the label from
`transfer_error_kind` or `transport_error_kind` instead, and add a match arm when a
new variant appears.

## Reviewing a change

Every new `info!`, `warn!`, or `debug!` needs one question answered: could any field
carry a name, an address, or key material at runtime? If it can, log a count, a UUID,
or a fixed label instead.
