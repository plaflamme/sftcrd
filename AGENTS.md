# AGENTS.md

Pure-Rust software smart card and FIDO2 authenticator (`sftcrd`) implementing PIV, OpenPGP Card v3.4, and FIDO2 (CTAP 2.0 / 2.1) applets over a custom PC/SC-Lite IFD handler (`sftcrd pcscd`), VSmartCard TCP (`sftcrd vpcd`), and Linux `/dev/uhid` (`--uhid` / `sftcrd uhid`).

## Layout

- `Cargo.toml`: Virtual Cargo workspace root, shared `[workspace.package]`, `[workspace.dependencies]`, `[workspace.lints.clippy]` (`pedantic = "warn"`), and `[workspace.lints.rustdoc]` (`all = "deny"`).
- `crates/sftcrd-tlv/`: BER-TLV encoder/decoder (`encoder.rs`, `decoder.rs`, `tag.rs`, `length.rs`, `value.rs`, `macros.rs`).
- `crates/sftcrd-apdu/`: Shared ISO 7816-4 APDU helpers, tracing, and Yubico management hooks (`apdu.rs`, `trace.rs`, `yubico.rs`).
- `crates/sftcrd-key/`: Shared asymmetric key generation, PEM/DER encoding, and cryptographic primitives (`lib.rs`, `der.rs`, `pem.rs`).
- `crates/sftcrd-piv/`: PIV applet (NIST SP 800-73-4 / FIPS 201 + Yubico extensions): slots, PIN/PUK, `9B` management key, `GENERAL AUTHENTICATE`, keygen, attestation, and TOML config (`piv.rs`, `slot.rs`, `pin.rs`, `management.rs`, `general_auth.rs`, `keygen.rs`, `attest.rs`, `config.rs`).
- `crates/sftcrd-pgp/`: OpenPGP Card v3.4 applet: `sign`/`decrypt`/`aut` slots, `PW1`/`RC`/`PW3` PINs, PSO, keygen, and TOML config (`pgp.rs`, `slot.rs`, `pin.rs`, `pso.rs`, `auth.rs`, `keygen.rs`, `config.rs`).
- `crates/sftcrd-fido/`: FIDO2 / CTAP 2.0 & 2.1 applet: `MakeCredential`, `GetAssertion`, `ClientPIN`, `CredentialManagement`, `AuthenticatorConfig`, COSE/CBOR, attestation, ISO 7816-4 APDU framing, and TOML config (`fido.rs`, `make_credential.rs`, `get_assertion.rs`, `pin.rs`, `cred_mgmt.rs`, `auth_config.rs`, `attest.rs`, `apdu.rs`, `config.rs`).
- `crates/sftcrd-ifd-proto/`: Wire protocol shared between `sftcrd pcscd` and `sftcrd-ifd`.
- `crates/sftcrd-ifd/`: PC/SC-Lite IFD Handler v3 `cdylib` (`libsftcrd_ifd.so` / `libsftcrd_ifd.dylib`) bridging `pcscd` / SmartCardServices to `sftcrd` over a Unix domain socket (`abi.rs`, `channel.rs`, `ffi.rs`).
- `crates/sftcrd/`: Daemon library and CLI binary (`main.rs`, `session.rs`, `pcscd.rs`, `vpcd.rs`, `uhid.rs`), including the hidden `config-reference` subcommand (`toml-example`).
- `nix/`: NixOS (`module.nix`) and nix-darwin (`darwin-module.nix`) modules sharing `common-options.nix`, mdbook documentation (`docs.nix`), portable release tarballs & `.deb` packaging (`release.nix`), NixOS VM E2E checks (`checks/`), and CI-only macOS E2E apps (`apps/`).
- `docs/`: mdbook documentation chapters (`installation/`, `applets.md`, `cli.md`, `config.md`, `development.md`); `README.md` is mounted directly as the book overview (`index.md`).

## Verification

Run before finishing changes:

```bash
cargo fmt
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Note: `[workspace.lints.clippy] pedantic = "warn"` and `[workspace.lints.rustdoc] all = "deny"` are enabled in `Cargo.toml`.

For Nix, module, documentation, or end-to-end changes (on `x86_64-linux`):

```bash
nix flake check -L
nix build -L .#docs
```

## macOS E2E Apps (`nix run .#e2e-*`)

- **Do NOT run `nix run .#e2e-*` apps on a developer or personal macOS machine.**
- On macOS, use `cargo test --workspace`, `cargo clippy --workspace --all-targets`, or `nix flake check` for local verification instead, and let CI run the `e2e-*` apps on ephemeral `macos-latest` runners.

## Conventions & Guardrails

- **Commits:** Use [Conventional Commits](https://www.conventionalcommits.org/) (e.g. `feat(fido): ...`, `fix(piv): ...`, `docs: ...`, `refactor(pgp): ...`).
- **Issue tracking:** Track tasks with beads (`bd list`, `bd show <id>`, `bd close <id>`).
- **Config & CLI parity:** When adding or changing CLI options in `crates/sftcrd/src/main.rs`, update `nix/common-options.nix` / `nix/module.nix` / `nix/darwin-module.nix` and `docs/cli.md` as appropriate. When changing TOML config structs (`CardConfig`, `PivConfig`, `PgpConfig`, `FidoConfig`), keep `toml-example` derives/annotations up to date so `sftcrd config-reference` stays accurate.
- **Rustdoc cleanliness:** Keep doc comments valid across all workspace crates (`rustdoc::all = "deny"`), as `nix build .#docs` builds workspace rustdoc.
- **Testing:** Keep `cargo test --workspace` self-contained without requiring live `pcscd`, `/dev/uhid`, or SmartCardServices; exercise full PC/SC, `vpcd`, and `uhid` integration in `nix/checks/`.
