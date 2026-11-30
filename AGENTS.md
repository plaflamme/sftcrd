# Agent Guidelines

## macOS E2E Apps (`nix run .#e2e-*`)

- **Do NOT run `nix run .#e2e-*` apps on a developer or personal macOS machine.**
- The `aarch64-darwin` `e2e-*` flake apps (defined under `nix/apps/`) are intended exclusively for ephemeral CI runners. They move pre-existing `/etc` files aside (`*.before-nix-darwin`) and run `sudo darwin-rebuild switch` directly against the host, overwriting the active `nix-darwin` system generation, `/etc/reader.conf`, SmartCardServices drivers, and `launchd` daemons.
- On macOS, use `cargo test --workspace`, `cargo clippy --workspace --all-targets`, or `nix flake check` for local verification instead, and let CI run the `e2e-*` apps on ephemeral `macos-latest` runners.
