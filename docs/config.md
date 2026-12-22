# Configuration Reference

`sftcrd` may be initialized with state via a TOML configuration file (`--config <PATH>` or `services.sftcrd.config` in NixOS / nix-darwin).

The top-level table configures the card `serial` and three optional applet sections:

- `[piv]`: PIV PIN/PUK, management key, attestation key/certificate, slot keys/certificates, and non-slot data objects (`[piv.data]`).
- `[pgp]`: OpenPGP Card PINs, cardholder metadata, and `sign`/`decrypt`/`aut` slot keys.
- `[fido]`: FIDO2 (CTAP 2.0 / 2.1) Client PIN, minimum PIN length, retry limit, `always_uv`, AAGUID, firmware version, resident credential capacity, `user_presence` policy (`"accept"`, `"deny"`, or `"timeout"`), optional custom P-256 `[fido.attestation]` key/certificate, and optional pre-provisioned `[[fido.credentials]]` discoverable credentials.

The FIDO2 applet is always accessible over PC/SC APDU (Linux and macOS). On Linux, pass `--uhid` to `sftcrd pcscd` / `sftcrd vpcd`, run `sftcrd uhid`, or enable `services.sftcrd.uhid.enable = true;` in NixOS to also expose the same FIDO2 state as a virtual USB HID device (`/dev/hidraw*`).

## Full TOML Reference

{{#include generated/config-reference.md}}
