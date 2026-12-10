# Standalone CLI

`sftcrd` exposes three transport subcommands:

- **`sftcrd pcscd`**: Listens on a Unix domain socket (or uses systemd socket activation via `LISTEN_PID` / `LISTEN_FDS`) for `libsftcrd_ifd.so` / `libsftcrd_ifd.dylib` connections.
- **`sftcrd vpcd`**: Listens on a TCP socket for `vsmartcard-vpcd` (configured in connect mode).
- **`sftcrd uhid`** *(Linux only)*: Exposes the FIDO2 authenticator as a standalone virtual USB HID device via `/dev/uhid`.

## Release Tarballs

Pre-built tarballs are published on [GitHub Releases](https://github.com/plaflamme/sftcrd/releases/latest) for:

- `x86_64-unknown-linux-gnu` (`bin/sftcrd` and `lib/libsftcrd_ifd.so`)
- `aarch64-unknown-linux-gnu` (`bin/sftcrd` and `lib/libsftcrd_ifd.so`)
- `aarch64-apple-darwin` (`bin/sftcrd` and `lib/ifd-sftcrd.bundle`)

Download, extract, and run `sftcrd` directly:

```bash
VERSION=0.2.0
TARGET=x86_64-unknown-linux-gnu # or aarch64-unknown-linux-gnu, aarch64-apple-darwin
curl -fsSLO "https://github.com/plaflamme/sftcrd/releases/download/v${VERSION}/sftcrd-${VERSION}-${TARGET}.tar.gz"
tar -xzf "sftcrd-${VERSION}-${TARGET}.tar.gz"
"./sftcrd-${VERSION}-${TARGET}/bin/sftcrd" pcscd --socket /tmp/sftcrd.sock --config ./card.toml
```

## Nix & Cargo

Run directly with Nix or Cargo:

```bash
# Direct pcscd (Unix socket) mode (add --uhid on Linux for virtual USB HID FIDO2):
nix run github:plaflamme/sftcrd -- pcscd --socket /run/sftcrd/sftcrd.sock --config ./card.toml

# VSmartCard (vpcd TCP) mode:
nix run github:plaflamme/sftcrd -- vpcd --host 127.0.0.1 --port 35963 --config ./card.toml

# Standalone Linux UHID FIDO2 mode:
nix run github:plaflamme/sftcrd -- uhid --config ./card.toml

# Or inside the repo devShell:
cargo run -p sftcrd -- pcscd --socket /tmp/sftcrd.sock --config ./card.toml
```

See the [CLI Reference](../cli.md) for all flags and defaults, and the [Configuration Reference](../config.md) for the TOML schema.
