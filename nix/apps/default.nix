{
  pkgs,
  nix-darwin,
  self,
  system,
  ...
}:
let
  mkDarwinApps =
    builtins.listToAttrs (
      map
        (name:
          let
            appName = pkgs.lib.strings.removeSuffix ".nix" name;
            script = import ./darwin/${name} { inherit pkgs self system; };
          in
          {
            name = appName;
            value = {
              type = "app";
              program = pkgs.lib.getExe (
                pkgs.writeShellApplication {
                  name = appName;
                  runtimeInputs = [
                    nix-darwin.packages.${system}.darwin-rebuild
                  ]
                  ++ (script.runtimeInputs or [ ]);
                  text = ''
                    dump_log() {
                      if [ -f /var/log/sftcrd.log ]; then
                        echo "--- /var/log/sftcrd.log ---" >&2
                        cat /var/log/sftcrd.log >&2
                      fi
                    }
                    trap dump_log ERR

                    system="${self.darwinConfigurations.test-host.system}"
                    # Back up pre-existing /etc files managed by nix-darwin (e.g. modified by install-nix-action)
                    # so nix-darwin's activation checks do not abort on the ephemeral runner.
                    while IFS= read -r -d "" f; do
                      rel="''${f#"$system/etc/"}"
                      if [ -e "/etc/$rel" ] && [ "$(readlink "/etc/$rel" || true)" != "/etc/static/$rel" ]; then
                        sudo mv "/etc/$rel" "/etc/$rel.before-nix-darwin"
                      fi
                    done < <(find -H "$system/etc" -type l -print0)
                    if [ -f /etc/profile ] && grep -q 'etc/profile.d/nix-daemon.sh' /etc/profile; then
                      sudo mv /etc/profile /etc/profile.before-nix-darwin
                    fi
                    sudo --preserve-env=PATH "$(command -v darwin-rebuild)" switch --flake "${self}#test-host"

                    ${script.text}
                  '';
                }
              );
            };
          }
        )
        (builtins.attrNames (builtins.readDir ./darwin))
    );
in
pkgs.lib.optionalAttrs (system == "aarch64-darwin") mkDarwinApps
