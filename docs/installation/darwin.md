# nix-darwin (macOS)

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

> **Note:** `vpcd` and `uhid` modes are Linux/NixOS-only; `darwinModules.sftcrd` always uses the direct IFD handler (`sftcrd pcscd`) registered via `/etc/reader.conf`, which exposes PIV, OpenPGP, and FIDO2 over PC/SC APDU. See the [nix-darwin Module Options](../options-darwin.md) for Darwin-specific settings (`bundlePath`) and the [Configuration Reference](../config.md) for the `config` schema.
