{
  darwinModule,
  nix-darwin,
  lib,
}:
let
  mkDarwinConfigs =
    suite:
    builtins.listToAttrs (
      map
        (
          file:
          let
            testName = lib.strings.removeSuffix ".nix" file;
            testDef = import ./${suite}/${file};
            sftcrdConfig = testDef.nodes.host.services.sftcrd.config or null;
          in
          {
            name = "e2e-${suite}-${testName}";
            value = nix-darwin.lib.darwinSystem {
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
                    config = sftcrdConfig;
                  };
                }
              ];
            };
          }
        )
        (builtins.attrNames (builtins.readDir ./${suite}))
    );
in
(mkDarwinConfigs "piv") // (mkDarwinConfigs "pgp")
