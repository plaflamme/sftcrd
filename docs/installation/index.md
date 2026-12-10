# Installation & Setup

`sftcrd` can be run in CI via GitHub Actions, installed from a `.deb` package on [Debian / Ubuntu](debian.md), configured as a [NixOS](nixos.md) or [nix-darwin (macOS)](darwin.md) service, or run directly via the [Standalone CLI](standalone.md).

## GitHub Actions

To set up `sftcrd` in GitHub Actions workflows, use the [`plaflamme/setup-sftcrd`](https://github.com/plaflamme/setup-sftcrd) action. See that repository for available inputs and usage examples.

## Installation Guides

- [Debian / Ubuntu](debian.md) — Install the published `.deb` package with `apt`
- [NixOS](nixos.md) — Enable `services.sftcrd` with `pcscd`, `vpcd`, or `uhid`
- [nix-darwin (macOS)](darwin.md) — Enable `services.sftcrd` with SmartCardServices and `launchd`
- [Standalone CLI](standalone.md) — Run `sftcrd` directly with Nix or Cargo
