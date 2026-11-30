{
  darwinModule,
  nix-darwin,
  keyroostctl,
}:
let
  darwinConfig = nix-darwin.lib.darwinSystem {
    system = "aarch64-darwin";
    modules = [
      darwinModule
      (
        { pkgs, ... }:
        {
          nixpkgs.hostPlatform = "aarch64-darwin";
          system.stateVersion = 6;
          nix.enable = false;
          environment.systemPackages = [
            keyroostctl
            pkgs.yubico-piv-tool
          ];
          services.sftcrd = {
            enable = true;
            log-level = "trace";
            # Tether to the Virtual USB Digitizer present on macos-latest GHA VMs
            usbDevices = [
              {
                vendorId = "0x05ac";
                productId = "0x8106";
              }
            ];
            config = {
              serial = 12345;
              piv.slots."9a".key = "p256";
              pgp = {
                name = "Test<<User";
                slots.sign.key = "ed25519";
              };
            };
          };
        }
      )
    ];
  };
in
{
  config = darwinConfig;
  darwin-module = darwinConfig.system;
}
