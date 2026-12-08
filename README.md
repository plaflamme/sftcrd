# sftcrd

[![check](https://github.com/plaflamme/sftcrd/actions/workflows/check.yaml/badge.svg)](https://github.com/plaflamme/sftcrd/actions/workflows/check.yaml)
[![rustdoc](https://img.shields.io/badge/docs-rustdoc-blue)](https://plaflamme.github.io/sftcrd/rustdoc/index.html)

`sftcrd` (*soft card*) is a pure-Rust software implementation of a [Smart Card](https://en.wikipedia.org/wiki/Smart_card) and FIDO2 authenticator designed to make testing software that relies on smart cards or security keys easier. It connects directly to `pcscd` (Linux) or SmartCardServices (macOS) via a custom PC/SC-Lite [IFD Handler](https://pcsclite.apdu.fr/api/group__IFDHandler.html#details) (`libsftcrd_ifd.so` / `libsftcrd_ifd.dylib`) over a Unix domain socket, via the [VSmartCard](https://github.com/frankmorgner/vsmartcard) (`vpcd`) TCP protocol on Linux, or as a virtual USB HID FIDO2 security key via Linux `/dev/uhid`, and can run as a NixOS service, a nix-darwin service, or a standalone binary.

> [!WARNING]
> This project makes no guarantees about the correctness of its cryptographic functionalities. Do not use this project for production or physical smart card deployments.

## Features

- **PIV Applet** (NIST SP 800-73-4 / FIPS 201 with Yubico extensions):
  - Standard slots (`9A`, `9C`, `9D`, `9E`) and 20 retired key-management slots (`82`–`95`)
  - `9B` management key (`3DES`, `AES-128`, `AES-192`, `AES-256`) and `F9` key attestation
  - Application PIN/PUK, CHUID, PIN-protected data, and Yubico extensions (`GetVersion`, `GetSerial`, `GetMetadata`, `ImportAsymmetricKey`, `MoveKey`, `SetManagementKey`, `SetPinRetries`, `Reset`, `Attest`)
- **OpenPGP Card v3.4 Applet**:
  - Signature (`sign`), decryption (`decrypt`), and authentication (`aut`) slots
  - `PW1` (user), `RC` (resetting code), and `PW3` (admin) PINs with retry counters
  - `PSO:CDS`, `PSO:DECIPHER`, `INTERNAL AUTHENTICATE`, key generation/import, cardholder metadata, and `TERMINATE DF` / `ACTIVATE FILE` factory reset
- **FIDO2 (CTAP 2.0 / 2.1) Applet**:
  - `FIDO_2_0`, `FIDO_2_1_PRE`, and `FIDO_2_1` (`MakeCredential`, `GetAssertion`, `GetNextAssertion`, `GetInfo`, `ClientPIN` v1/v2, `Reset`, `CredentialManagement`, `Selection`, `AuthenticatorConfig`)
  - COSE signing algorithms: `ES256` (P-256), `EdDSA` (Ed25519), `ES384` (P-384), and `RS256` (RSA-2048)
  - Extensions: `credProtect`, `hmac-secret`, and `minPinLength`; packed X.509 attestation; discoverable (resident) and non-resident credentials
- **Supported Key Algorithms**:
  - RSA (`1024`, `2048`, `3072`, `4096`)
  - NIST ECC (`P-256`, `P-384`, `P-521`)
  - `Ed25519` and `X25519`
- **Multiple Transports**:
  - **Direct `pcscd` (`pcscd`, default)**: Custom PC/SC-Lite IFD Handler v3 shared library (`libsftcrd_ifd.so` on Linux, `libsftcrd_ifd.dylib` on macOS) communicating with `sftcrd pcscd` over a Unix domain socket (with systemd socket activation support on Linux and no `vsmartcard-vpcd` dependency). Exposes PIV, OpenPGP, and FIDO2 (over ISO 7816 APDU, AID `A0000006472F0001`).
  - **VSmartCard (`vpcd`)**: TCP listener (`sftcrd vpcd`) compatible with `vsmartcard-vpcd` (Linux / NixOS only).
  - **Linux UHID (`--uhid` / `sftcrd uhid`)**: Virtual USB HID FIDO2 security key (`CTAPHID`, VID `0x1209`, PID `0x5F7C`) via `/dev/uhid`, exposing `/dev/hidraw*` for `libfido2`, OpenSSH (`sk-*`), and WebAuthn clients (Linux / NixOS only; runs alongside `pcscd`/`vpcd` sharing the same FIDO2 state, or standalone).
- **Declarative Initial State**: Pre-populate keys, certificates, PINs, serial number, and policies from a TOML file, NixOS configuration, or nix-darwin configuration.

> [!NOTE]
> Card state is held **in memory for the lifetime of the `sftcrd` process** and persists across PC/SC and `vpcd` client reconnections. Restarting `sftcrd` re-initializes the card from the `--config` file (or factory defaults).

### Factory Defaults

When started without overrides in `--config`:

| Setting | Default |
| :--- | :--- |
| Serial number | `87654321` |
| ATR | `3BFD1300008131FE158073C021C057597562694B657940` (YubiKey 5.7) |
| PIV PIN / PUK | `123456` (5 tries) / `12345678` (3 tries) |
| PIV 9B Management Key | `010203040506070801020304050607080102030405060708` (3DES) |
| OpenPGP User PIN (`PW1`) | `123456` (3 tries) |
| OpenPGP Admin PIN (`PW3`) | `12345678` (3 tries) |
| OpenPGP Resetting Code (`RC`) | Unset (3 tries) |
| FIDO2 Client PIN | Unset (min length `4`, `8` tries) |
| FIDO2 AAGUID | `53465443524446328000000000000001` |
| FIDO2 Resident Credentials / UP | Max `25` / `"accept"` |

## Getting Started

### GitHub Actions

To set up `sftcrd` in GitHub Actions workflows, use the [`plaflamme/setup-sftcrd`](https://github.com/plaflamme/setup-sftcrd) action. See that repository for available inputs and usage examples.

### NixOS Module

Enable `services.sftcrd` in your NixOS configuration. Typically, this would not be added to an actual hosts's configuration, but rather a NixOS VM used during tests.
Refer to the flake's own `e2e` checks for examples.

By default (`mode = "pcscd"`), the module configures `services.pcscd` with `libsftcrd_ifd.so` and a socket-activated `sftcrd.socket` / `sftcrd.service` — no `vsmartcard-vpcd` required:

```nix
{
  inputs = {
    sftcrd.url = "github:plaflamme/sftcrd";
  };
  outputs = { sftcrd, ... }: {
    nixosConfigurations.my-host = {
      imports = [
        sftcrd.nixosModules.sftcrd
      ];
      services.sftcrd = {
        enable = true;
        # mode = "pcscd"; # default (direct pcscd over Unix socket); or "vpcd" for VSmartCard TCP
        # uhid.enable = true; # also expose FIDO2 as a virtual USB HID device (/dev/hidraw*)

        # Optionally configure the card's initial state
        config = {
          serial = 12345;

          piv.slots."9a" = {
            key = ''
              -----BEGIN PRIVATE KEY-----
              MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgYMU8CVjfJeB+70ru
              /NHmQO6CQSZFQmisQ79g//CB/4WhRANCAATHXXM5uR7Wo+zCW1bycqXoqy/9wRVQ
              v75NJ4SWaIbfBJB1wobcA3M3qcIhRgtE3dxX3MX9yxFBcF7JQ6X/bLfI
              -----END PRIVATE KEY-----
            '';
          };

          pgp = {
            name = "Doe<<Jane";
            slots.sign.key = "ed25519";
          };

          fido = {
            pin = "123456";
          };
        };
      };
    };
  };
}
```

To use the VSmartCard TCP transport instead, set `services.sftcrd.mode = "vpcd";` (which enables `services.vsmartcard-vpcd` and configures `sftcrd vpcd`).

To also expose the FIDO2 authenticator as a virtual USB HID device (`/dev/hidraw*`) for `libfido2` and OpenSSH `sk-*` keys, set `services.sftcrd.uhid.enable = true;`. This loads the `uhid` kernel module, passes `--uhid` to `sftcrd`, starts `sftcrd.service` at boot, and installs a udev rule (`TAG+="uaccess"`, `MODE="0660"`) for the virtual device.

Refer to the [NixOS / nix-darwin module options](https://plaflamme.github.io/sftcrd/options.html) and the [configuration reference](https://plaflamme.github.io/sftcrd/config.html) for all available settings.

Once `sftcrd` is running, interact with it through PC/SC:

```bash
$ nix shell nixpkgs#opensc --command opensc-tool -l
# Detected readers (pcsc)
Nr.  Card  Features  Name
0    Yes             sftcrd 00 00
```

```bash
$ nix shell nixpkgs#opensc --command opensc-tool -r "sftcrd 00 00" -a
3b:fd:13:00:00:81:31:fe:15:80:73:c0:21:c0:57:59:75:62:69:4b:65:79:40
```

```bash
$ nix shell nixpkgs#yubico-piv-tool --command yubico-piv-tool -r "sftcrd" -a status
Version:        5.7.4
Serial Number:  12345
CHUID:  No data available
CCC:    No data available
All non-listed slots are empty
PIN tries left: 5
```

```bash
$ gpg --card-status
```

### nix-darwin Module (macOS)

Enable `services.sftcrd` in your [nix-darwin](https://github.com/nix-darwin/nix-darwin) configuration by importing `sftcrd.darwinModules.sftcrd`. The module installs `ifd-sftcrd.bundle` (to `services.sftcrd.bundlePath`, default `/usr/local/libexec/SmartCardServices/drivers/ifd-sftcrd.bundle`), configures `/etc/reader.conf` for macOS SmartCardServices (`com.apple.ifdreader`), and runs `sftcrd pcscd` as a `launchd` daemon listening on `/var/run/sftcrd/sftcrd.sock`:

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nix-darwin = {
      url = "github:nix-darwin/nix-darwin/master";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    sftcrd.url = "github:plaflamme/sftcrd";
  };
  outputs = { nix-darwin, sftcrd, ... }: {
    darwinConfigurations.my-mac = nix-darwin.lib.darwinSystem {
      system = "aarch64-darwin";
      modules = [
        sftcrd.darwinModules.sftcrd
        {
          services.sftcrd = {
            enable = true;

            # Optionally configure the card's initial state
            config = {
              serial = 12345;
              piv.slots."9a".key = "p256";
              pgp = {
                name = "Doe<<Jane";
                slots.sign.key = "ed25519";
              };
            };
          };
        }
      ];
    };
  };
}
```

> [!NOTE]
> `vpcd` and `uhid` modes are Linux/NixOS-only; `darwinModules.sftcrd` always uses the direct IFD handler (`sftcrd pcscd`) registered via `/etc/reader.conf`, which exposes PIV, OpenPGP, and FIDO2 over PC/SC APDU. See the [module options](https://plaflamme.github.io/sftcrd/options.html) for Darwin-specific settings (`bundlePath`).

### Standalone CLI

`sftcrd` exposes three transport subcommands:

- **`sftcrd pcscd`**: Listens on a Unix domain socket (or uses systemd socket activation via `LISTEN_PID` / `LISTEN_FDS`) for `libsftcrd_ifd.so` / `libsftcrd_ifd.dylib` connections.
- **`sftcrd vpcd`**: Listens on a TCP socket for `vsmartcard-vpcd` (configured in connect mode).
- **`sftcrd uhid`** *(Linux only)*: Exposes the FIDO2 authenticator as a standalone virtual USB HID device via `/dev/uhid`.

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

Available CLI options:

- Global options:
  - `--atr <HEX>`: ATR presented to PC/SC clients as a hex string (default: YubiKey 5.7 ATR)
  - `-c, --config <PATH>`: Path to a TOML configuration file to initialize card state
  - `RUST_LOG`: Controls log verbosity via `tracing` (default: `info`, e.g. `RUST_LOG=trace` to inspect APDUs)
- `sftcrd pcscd`:
  - `--socket <PATH>`: Unix domain socket path to bind (default: `/run/sftcrd/sftcrd.sock` on Linux, `/var/run/sftcrd/sftcrd.sock` on macOS; ignored when systemd socket activation is active)
  - `--uhid` *(Linux only)*: Also expose the FIDO2 authenticator as a virtual USB HID device via `/dev/uhid`
- `sftcrd vpcd`:
  - `--host <HOST>`: Host address to bind the TCP listener on (default: `127.0.0.1`)
  - `--port <PORT>`: TCP port to listen on for `vpcd` connections (default: `35963`)
  - `--uhid` *(Linux only)*: Also expose the FIDO2 authenticator as a virtual USB HID device via `/dev/uhid`
- `sftcrd uhid` *(Linux only)*:
  - Runs the standalone `/dev/uhid` FIDO2 CTAPHID transport without a PC/SC listener

## Development & Testing

Enter the Nix development shell (`nix develop`) or use `direnv`, then run Rust unit tests and lints:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets
```

### NixOS VM Integration Checks

On `x86_64-linux`, the flake defines NixOS VM integration tests under `nix/checks/piv/`, `nix/checks/pgp/`, and `nix/checks/ifd/` exercising `sftcrd` end-to-end against `pcscd`, `libsftcrd_ifd.so`, `vpcd`, `opensc-tool`, `keyroostctl`, `yubico-piv-tool`, `gnupg`, and `openssl`:

```bash
# Run all checks (including VM tests on x86_64-linux)
nix flake check

# Run individual VM tests
nix build -L .#checks.x86_64-linux.vm-ifd-reconnect
nix build -L .#checks.x86_64-linux.vm-ifd-vpcd
nix build -L .#checks.x86_64-linux.vm-piv-info
nix build -L .#checks.x86_64-linux.vm-pgp-info
```

### macOS Integration Tests (CI Only)

On `aarch64-darwin`, the flake exposes `e2e-*` apps (`nix/apps/`) that run the `piv` and `pgp` integration test suites against macOS SmartCardServices.

> [!CAUTION]
> **Do not run `nix run .#e2e-*` on your own macOS machine.** These apps are designed exclusively for ephemeral CI runners: they move existing `/etc` files aside (`*.before-nix-darwin`) and run `sudo darwin-rebuild switch` directly on the host, which will overwrite your `nix-darwin` configuration, `/etc/reader.conf`, and `launchd` services.

### Documentation

Build the static documentation site (powered by `ndg`, including generated NixOS and nix-darwin module options and `sftcrd config-reference`) locally:

```bash
nix build -L .#docs
```

## Releasing

All workspace crates inherit their version from `[workspace.package].version` in `Cargo.toml`. Releases and changelog updates are managed with [`release-plz`](https://release-plz.dev/) (`release-plz.toml`, `git_only = true`), also available in `nix develop`.

1. Dispatch `.github/workflows/release-plz.yml` (`workflow_dispatch`) to open or update the release PR (or run `release-plz update` / `release-plz set-version sftcrd@<X.Y.Z>` locally).
2. Merge the release PR into `main`. `.github/workflows/release-plz.yml` automatically runs `release-plz release`, creates tag `v<X.Y.Z>` and a draft GitHub Release, and invokes `.github/workflows/release.yml` to build the portable Linux and macOS tarballs and `.deb` packages, generate `SHA256SUMS`, attach them to the release, and publish it.
3. If an artifact build or upload fails transiently, re-run `.github/workflows/release.yml` via `workflow_dispatch` with the `v<X.Y.Z>` tag.
