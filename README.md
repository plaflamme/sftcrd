# sftcrd

[![check](https://github.com/plaflamme/sftcrd/actions/workflows/check.yaml/badge.svg)](https://github.com/plaflamme/sftcrd/actions/workflows/check.yaml)
[![docs](https://img.shields.io/badge/docs-mdbook-blue)](https://plaflamme.github.io/sftcrd/)
[![rustdoc](https://img.shields.io/badge/docs-rustdoc-blue)](https://plaflamme.github.io/sftcrd/rustdoc/index.html)

`sftcrd` (*soft card*) is a pure-Rust software implementation of a [Smart Card](https://en.wikipedia.org/wiki/Smart_card) and FIDO2 authenticator designed to make testing software that relies on smart cards or security keys easier. It connects directly to `pcscd` (Linux) or SmartCardServices (macOS) via a custom PC/SC-Lite [IFD Handler](https://pcsclite.apdu.fr/api/group__IFDHandler.html#details) (`libsftcrd_ifd.so` / `libsftcrd_ifd.dylib`) over a Unix domain socket, via the [VSmartCard](https://github.com/frankmorgner/vsmartcard) (`vpcd`) TCP protocol on Linux, or as a virtual USB HID FIDO2 security key via Linux `/dev/uhid`, and can run as a NixOS service, a nix-darwin service, or a standalone binary.

> **Warning:** This project makes no guarantees about the correctness of its cryptographic functionalities. Do not use this project for production or physical smart card deployments.

## Features

- **PIV Applet** (NIST SP 800-73-4 / FIPS 201 with Yubico extensions): standard slots (`9A`, `9C`, `9D`, `9E`), 20 retired slots (`82`–`95`), `9B` management key (`3DES`, `AES-128/192/256`), and `F9` attestation.
- **OpenPGP Card v3.4 Applet**: `sign`, `decrypt`, and `aut` slots, `PW1`/`RC`/`PW3` PINs with retry counters, key generation/import, and factory reset.
- **FIDO2 (CTAP 2.0 / 2.1) Applet**: `ES256`, `EdDSA`, `ES384`, and `RS256` credentials, `ClientPIN` v1/v2, `CredentialManagement`, `credProtect`, `hmac-secret`, and `minPinLength`.
- **Supported Key Algorithms**: RSA (`1024`, `2048`, `3072`, `4096`), NIST ECC (`P-256`, `P-384`, `P-521`), `Ed25519`, and `X25519`.
- **Multiple Transports**: direct `pcscd` IFD handler (`sftcrd pcscd`), VSmartCard TCP (`sftcrd vpcd`), and Linux `/dev/uhid` virtual USB HID FIDO2 (`--uhid` / `sftcrd uhid`).
- **Declarative Initial State**: pre-populate keys, certificates, PINs, serial number, and policies from a TOML file, NixOS configuration, or nix-darwin configuration.

> **Note:** Card state is held **in memory for the lifetime of the `sftcrd` process** and persists across PC/SC and `vpcd` client reconnections. Restarting `sftcrd` re-initializes the card from the `--config` file (or factory defaults).

## Quick Start

### GitHub Actions

Use [`plaflamme/setup-sftcrd`](https://github.com/plaflamme/setup-sftcrd) to set up `sftcrd` in GitHub Actions workflows.

### Debian / Ubuntu

Install the published `.deb` package (`amd64` or `arm64`) from [GitHub Releases](https://github.com/plaflamme/sftcrd/releases/latest):

```bash
VERSION=0.2.0
ARCH=$(dpkg --print-architecture)
curl -fsSLO "https://github.com/plaflamme/sftcrd/releases/download/v${VERSION}/sftcrd_${VERSION}_${ARCH}.deb"
sudo apt-get update && sudo apt-get install -y "./sftcrd_${VERSION}_${ARCH}.deb"
```

### NixOS

```nix
{
  inputs.sftcrd.url = "github:plaflamme/sftcrd";

  outputs = { sftcrd, ... }: {
    nixosConfigurations.my-host = {
      imports = [ sftcrd.nixosModules.sftcrd ];
      services.sftcrd = {
        enable = true;
        config.serial = 12345;
      };
    };
  };
}
```

### Standalone CLI

Pre-built tarballs (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`) are available on [GitHub Releases](https://github.com/plaflamme/sftcrd/releases/latest), or run directly with Nix:

```bash
# Download and run from a release tarball (Linux x86_64 example):
VERSION=0.2.0
curl -fsSLO "https://github.com/plaflamme/sftcrd/releases/download/v${VERSION}/sftcrd-${VERSION}-x86_64-unknown-linux-gnu.tar.gz"
tar -xzf "sftcrd-${VERSION}-x86_64-unknown-linux-gnu.tar.gz"
"./sftcrd-${VERSION}-x86_64-unknown-linux-gnu/bin/sftcrd" pcscd --socket /tmp/sftcrd.sock --config ./card.toml

# Or run directly with Nix:
nix run github:plaflamme/sftcrd -- pcscd --socket /run/sftcrd/sftcrd.sock --config ./card.toml
```

See [Installation & Setup](https://plaflamme.github.io/sftcrd/installation/index.html) for full [Debian / Ubuntu](https://plaflamme.github.io/sftcrd/installation/debian.html), [NixOS](https://plaflamme.github.io/sftcrd/installation/nixos.html), [nix-darwin](https://plaflamme.github.io/sftcrd/installation/darwin.html), and [Standalone CLI](https://plaflamme.github.io/sftcrd/installation/standalone.html) setup guides.

## Documentation

- [Installation & Setup](https://plaflamme.github.io/sftcrd/installation/index.html) — GitHub Actions, [Debian / Ubuntu](https://plaflamme.github.io/sftcrd/installation/debian.html), [NixOS](https://plaflamme.github.io/sftcrd/installation/nixos.html), [nix-darwin (macOS)](https://plaflamme.github.io/sftcrd/installation/darwin.html), and [Standalone CLI](https://plaflamme.github.io/sftcrd/installation/standalone.html)
- [Applets & Defaults](https://plaflamme.github.io/sftcrd/applets.html) — Supported applets, key algorithms, transports, and factory defaults
- [CLI Reference](https://plaflamme.github.io/sftcrd/cli.html) — Subcommands, flags, and defaults
- [Configuration Reference](https://plaflamme.github.io/sftcrd/config.html) — Full TOML configuration schema
- [NixOS Module Options](https://plaflamme.github.io/sftcrd/options-nixos.html) — Generated NixOS module option reference
- [nix-darwin Module Options](https://plaflamme.github.io/sftcrd/options-darwin.html) — Generated nix-darwin module option reference
- [Development & Releasing](https://plaflamme.github.io/sftcrd/development.html) — Building, testing, NixOS VM checks, and releasing
- [Rustdoc](https://plaflamme.github.io/sftcrd/rustdoc/index.html) — Workspace crate API documentation
