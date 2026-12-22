# Applets & Defaults

`sftcrd` emulates a multi-applet smart card and FIDO2 authenticator in memory.

> **Note:** Card state is held **in memory for the lifetime of the `sftcrd` process** and persists across PC/SC and `vpcd` client reconnections. Restarting `sftcrd` re-initializes the card from the `--config` file (or factory defaults).

## Applets

- **PIV Applet** (NIST SP 800-73-4 / FIPS 201 with Yubico extensions):
  - Standard slots (`9A`, `9C`, `9D`, `9E`) and 20 retired key-management slots (`82`–`95`)
  - `9B` management key (`3DES`, `AES-128`, `AES-192`, `AES-256`) and `F9` key attestation
  - Application PIN/PUK, CHUID, PIN-protected data, and Yubico extensions (`GetVersion`, `GetSerial`, `GetMetadata`, `ImportAsymmetricKey`, `MoveKey`, `SetManagementKey`, `SetPinRetries`, `Reset`, `Attest`)
  - Cardholder Iris Images (`5F C1 21`, PIN-protected read) and PIV application data objects (`5F A1 00`–`5F A1 FF`, arbitrary opaque data written with the management key and readable without PIN)
- **OpenPGP Card v3.4 Applet**:
  - Signature (`sign`), decryption (`decrypt`), and authentication (`aut`) slots
  - `PW1` (user), `RC` (resetting code), and `PW3` (admin) PINs with retry counters
  - `PSO:CDS`, `PSO:DECIPHER`, `INTERNAL AUTHENTICATE`, key generation/import, cardholder metadata, and `TERMINATE DF` / `ACTIVATE FILE` factory reset
- **FIDO2 (CTAP 2.0 / 2.1) Applet**:
  - `FIDO_2_0`, `FIDO_2_1_PRE`, and `FIDO_2_1` (`MakeCredential`, `GetAssertion`, `GetNextAssertion`, `GetInfo`, `ClientPIN` v1/v2, `Reset`, `CredentialManagement`, `Selection`, `AuthenticatorConfig`)
  - COSE signing algorithms: `ES256` (P-256), `EdDSA` (Ed25519), `ES384` (P-384), and `RS256` (RSA-2048)
  - Extensions: `credProtect`, `hmac-secret`, and `minPinLength`; packed X.509 attestation; discoverable (resident) and non-resident credentials

## Supported Key Algorithms

- RSA (`1024`, `2048`, `3072`, `4096`)
- NIST ECC (`P-256`, `P-384`, `P-521`)
- `Ed25519` and `X25519`

## Transports

- **Direct `pcscd` (`pcscd`, default)**: Custom PC/SC-Lite [IFD Handler](https://pcsclite.apdu.fr/api/group__IFDHandler.html#details) v3 shared library (`libsftcrd_ifd.so` on Linux, `libsftcrd_ifd.dylib` on macOS) communicating with `sftcrd pcscd` over a Unix domain socket (with systemd socket activation support on Linux and no `vsmartcard-vpcd` dependency). Exposes PIV, OpenPGP, and FIDO2 (over ISO 7816 APDU, AID `A0000006472F0001`).
- **VSmartCard (`vpcd`)**: TCP listener (`sftcrd vpcd`) compatible with `vsmartcard-vpcd` (Linux / NixOS only).
- **Linux UHID (`--uhid` / `sftcrd uhid`)**: Virtual USB HID FIDO2 security key (`CTAPHID`, VID `0x1209`, PID `0x5F7C`) via `/dev/uhid`, exposing `/dev/hidraw*` for `libfido2`, OpenSSH (`sk-*`), and WebAuthn clients (Linux / NixOS only; runs alongside `pcscd`/`vpcd` sharing the same FIDO2 state, or standalone).

## Factory Defaults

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
