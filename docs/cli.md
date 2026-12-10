# CLI Reference

## Global Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `--atr <HEX>` | `3BFD1300008131FE158073C021C057597562694B657940` | ATR presented to PC/SC clients as a hex string (YubiKey 5.7 ATR) |
| `-c, --config <PATH>` | None | Path to a TOML configuration file to initialize card state |

Log verbosity is controlled via `RUST_LOG` using `tracing` (default: `info`, e.g. `RUST_LOG=trace` to inspect APDUs).

## Subcommands

### `sftcrd pcscd`

Listens on a Unix domain socket (or uses systemd socket activation via `LISTEN_PID` / `LISTEN_FDS`) for `libsftcrd_ifd.so` / `libsftcrd_ifd.dylib` connections.

| Option | Default | Description |
| :--- | :--- | :--- |
| `--socket <PATH>` | `/run/sftcrd/sftcrd.sock` (Linux), `/var/run/sftcrd/sftcrd.sock` (macOS) | Unix domain socket path to bind (ignored when systemd socket activation is active) |
| `--uhid` *(Linux only)* | `false` | Also expose the FIDO2 authenticator as a virtual USB HID device via `/dev/uhid` |

### `sftcrd vpcd`

Listens on a TCP socket for `vsmartcard-vpcd` (configured in connect mode).

| Option | Default | Description |
| :--- | :--- | :--- |
| `--host <HOST>` | `127.0.0.1` | Host address to bind the TCP listener on |
| `--port <PORT>` | `35963` | TCP port to listen on for `vpcd` connections |
| `--uhid` *(Linux only)* | `false` | Also expose the FIDO2 authenticator as a virtual USB HID device via `/dev/uhid` |

### `sftcrd uhid` *(Linux only)*

Runs the standalone `/dev/uhid` FIDO2 CTAPHID transport without a PC/SC listener.
