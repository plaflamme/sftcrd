# Development & Releasing

Enter the Nix development shell (`nix develop`) or use `direnv`, then run Rust unit tests and lints:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets
```

## NixOS VM Integration Checks

On `x86_64-linux`, the flake defines NixOS VM integration tests under `nix/checks/piv/`, `nix/checks/pgp/`, `nix/checks/fido/`, and `nix/checks/ifd/` exercising `sftcrd` end-to-end against `pcscd`, `libsftcrd_ifd.so`, `vpcd`, `opensc-tool`, `keyroostctl`, `yubico-piv-tool`, `gnupg`, and `openssl`:

```bash
# Run all checks (including VM tests on x86_64-linux)
nix flake check

# Run individual VM tests
nix build -L .#checks.x86_64-linux.e2e-ifd-reconnect
nix build -L .#checks.x86_64-linux.e2e-ifd-vpcd
nix build -L .#checks.x86_64-linux.e2e-piv-info
nix build -L .#checks.x86_64-linux.e2e-pgp-info
nix build -L .#checks.x86_64-linux.e2e-fido-libfido2
```

## macOS Integration Tests (CI Only)

On `aarch64-darwin`, the flake exposes `e2e-*` apps (`nix/apps/`) that run the `piv` and `pgp` integration test suites against macOS SmartCardServices.

> **Caution:** **Do not run `nix run .#e2e-*` on your own macOS machine.** These apps are designed exclusively for ephemeral CI runners: they move existing `/etc` files aside (`*.before-nix-darwin`) and run `sudo darwin-rebuild switch` directly on the host, which will overwrite your `nix-darwin` configuration, `/etc/reader.conf`, and `launchd` services.

## Documentation

Build the static documentation site (powered by `mdbook`, including generated NixOS and nix-darwin module options, `sftcrd config-reference`, and workspace `rustdoc`) locally:

```bash
nix build -L .#docs
```

## Releasing

All workspace crates inherit their version from `[workspace.package].version` in `Cargo.toml`. Releases and changelog updates are managed with [`release-plz`](https://release-plz.dev/) (`release-plz.toml`, `git_only = true`), also available in `nix develop`.

1. Dispatch `.github/workflows/release-plz.yml` (`workflow_dispatch`) to open or update the release PR (or run `release-plz update` / `release-plz set-version sftcrd@<X.Y.Z>` locally).
2. Merge the release PR into `main`. `.github/workflows/release-plz.yml` automatically runs `release-plz release`, creates tag `v<X.Y.Z>` and a draft GitHub Release, and invokes `.github/workflows/release.yml` to build the portable Linux and macOS tarballs and `.deb` packages, generate `SHA256SUMS`, attach them to the release, and publish it.
3. If an artifact build or upload fails transiently, re-run `.github/workflows/release.yml` via `workflow_dispatch` with the `v<X.Y.Z>` tag.
