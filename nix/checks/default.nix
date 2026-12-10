{
  pkgs,
  nixosModule,
  self,
  system,
  ...
}@args:
let
  keyroostctl = args.keyroostctl;
  mkChecks =
    suite: extraPackages:
    let
      suiteDir = ./${suite};
      commonModule = suiteDir + "/common.nix";
      testNames = map (name: pkgs.lib.strings.removeSuffix ".nix" name) (
        builtins.filter (name: name != "common.nix") (builtins.attrNames (builtins.readDir suiteDir))
      );
    in
    builtins.listToAttrs (
      map
        (
          test:
          let
            name = "e2e-${suite}-${test}";
          in
          {
            inherit name;
            value = pkgs.testers.runNixOSTest {

              inherit name;

            imports =
              pkgs.lib.optional (builtins.pathExists commonModule) commonModule
              ++ [
                ./${suite}/${test}.nix
              ];

            sshBackdoor.enable = true;

            nodes = {
              host =
                { pkgs, ... }:
                {
                  imports = [ nixosModule ];

                  services.sftcrd = {
                    enable = true;
                    log-level = "trace";
                  };

                  services.journald.settings.Journal = {
                    RateLimitIntervalSec = "0";
                    RateLimitBurst = 0;
                  };

                  environment.systemPackages = [
                    pkgs.openssl
                    keyroostctl
                  ]
                  ++ extraPackages;
                };
            };

            testScript = pkgs.lib.mkMerge [
              (pkgs.lib.mkBefore ''
                _test_passed = False
                _orig_release = host.release

                def _flush_logs_and_release():
                    if not _test_passed:
                        try:
                            host.execute("journalctl --sync")
                            _, logs = host.execute("journalctl -u sftcrd -u pcscd -b --no-pager -o short-precise")
                            print("=== journalctl (sftcrd, pcscd) ===")
                            print(logs)
                            _, scd_logs = host.execute("cat /tmp/scdaemon.log 2>/dev/null || true")
                            if scd_logs.strip():
                                print("=== /tmp/scdaemon.log ===")
                                print(scd_logs)
                        except Exception as exc:
                            print(f"Warning: failed to flush logs on failure: {exc}")
                    _orig_release()

                host.release = _flush_logs_and_release

                start_all()
                host.wait_for_unit("pcscd.socket")
                host.wait_for_unit("sftcrd.service")

                def keyroostctl(
                    args,
                    pin="123456",
                    mgmt="010203040506070801020304050607080102030405060708",
                    admin_pin="12345678",
                    **kwargs,
                ):
                    env_parts = []
                    if pin:
                        env_parts.append(f"PIN={pin}")
                    if mgmt:
                        env_parts.append(f"MGMT={mgmt}")
                    if admin_pin:
                        env_parts.append(f"ADMIN_PIN={admin_pin}")
                    for key, value in kwargs.items():
                        env_parts.append(f"{key}={value}")
                    env_str = " ".join(env_parts) + " " if env_parts else ""
                    cmd = f"{env_str}keyroostctl {args}"
                    return host.succeed(cmd)
              '')
              (pkgs.lib.mkAfter ''
                _test_passed = True
              '')
            ];
          };
        })
        testNames
    );
in
pkgs.lib.optionalAttrs (system == "x86_64-linux") (
  mkChecks "piv" [ pkgs.yubico-piv-tool ]
  // mkChecks "pgp" [ pkgs.gnupg ]
  // mkChecks "ifd" [
    pkgs.opensc
    pkgs.yubico-piv-tool
    pkgs.gnupg
  ]
  // mkChecks "fido" [
    pkgs.libfido2
    pkgs.openssh
  ]
)
// pkgs.lib.optionalAttrs (system == "aarch64-darwin") {
  darwin-module = pkgs.linkFarm "darwin-e2e-systems" (
    (pkgs.lib.mapAttrsToList (name: cfg: {
      name = "system-${name}";
      path = cfg.system;
    }) self.darwinConfigurations)
    ++ (pkgs.lib.mapAttrsToList (name: app: {
      name = "app-${name}";
      path = app.program;
    }) (self.apps.aarch64-darwin or { }))
  );
}
