# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.4](https://github.com/plaflamme/sftcrd/compare/v0.2.3...v0.2.4) - 2026-12-22

### Added

- *(piv)* support configuring data objects via [piv.data]

### Fixed

- *(piv)* clear stored data objects on empty PUT DATA

### Other

- update Cargo.lock dependencies

## [0.2.3](https://github.com/plaflamme/sftcrd/compare/v0.2.2...v0.2.3) - 2026-12-17

### Fixed

- *(key,pgp)* avoid left-padding P-521 digests to 66 bytes for ecdsa 0.17.1

### Other

- update Cargo.lock dependencies

## [0.2.2](https://github.com/plaflamme/sftcrd/compare/v0.2.1...v0.2.2) - 2026-12-16

### Added

- *(piv)* support generating slot certificates from config ([#37](https://github.com/plaflamme/sftcrd/pull/37))

### Fixed

- proper select response

## [v0.2.1]

### Added

- `.deb` package: ship `sftcrd.socket` and `sftcrd.service` systemd units, `/etc/default/sftcrd`, `sysusers.d` (`sftcrd` user/group), and `udev` rules for `/dev/uhid` and virtual `hidraw` devices
- `.deb` package: ship `/usr/share/polkit-1/rules.d/50-sftcrd-pcscd.rules` for automatic `pcscd` access to `sftcrd` readers when `polkitd` is active

### Changed

- Migrate documentation site to `mdbook` with installation guides (Debian/Ubuntu, NixOS, nix-darwin, standalone CLI), NixOS/nix-darwin module option references, and embedded TOML configuration reference

## [v0.2.0]

* added FIDO2 support through PC/SC and UHID
