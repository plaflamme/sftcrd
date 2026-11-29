{
  darwinModule,
  nix-darwin,
}:
let
  darwinConfig = nix-darwin.lib.darwinSystem {
    system = "aarch64-darwin";
    modules = [
      darwinModule
      {
        nixpkgs.hostPlatform = "aarch64-darwin";
        system.stateVersion = 6;
        nix.enable = false;
        services.sftcrd = {
          enable = true;
          log-level = "trace";
          usbDevices = [
            {
              vendorId = "0x05AC";
              productId = "0x8242";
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
    ];
  };
in
{
  darwin-module = darwinConfig.system;
}
