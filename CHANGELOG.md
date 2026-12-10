# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [v0.2.1]

### Added

- `.deb` package: ship `sftcrd.socket` and `sftcrd.service` systemd units, `/etc/default/sftcrd`, `sysusers.d` (`sftcrd` user/group), and `udev` rules for `/dev/uhid` and virtual `hidraw` devices
- `.deb` package: ship `/usr/share/polkit-1/rules.d/50-sftcrd-pcscd.rules` for automatic `pcscd` access to `sftcrd` readers when `polkitd` is active

### Changed

- Migrate documentation site to `mdbook` with installation guides (Debian/Ubuntu, NixOS, nix-darwin, standalone CLI), NixOS/nix-darwin module option references, and embedded TOML configuration reference

## [v0.2.0]

* added FIDO2 support through PC/SC and UHID
