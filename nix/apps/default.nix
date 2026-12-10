{
  pkgs,
  nix-darwin,
  keyroostctl,
  self,
  system,
  ...
}:
let
  mkDarwinApps =
    suite: extraPackages:
    builtins.listToAttrs (
      map
        (
          file:
          let
            testName = pkgs.lib.strings.removeSuffix ".nix" file;
            appName = "e2e-${suite}-${testName}";
            rawTestDef = import ../checks/${suite}/${file};
            testDef =
              if builtins.isFunction rawTestDef then rawTestDef { inherit pkgs; } else rawTestDef;
            testScript = pkgs.writeText "${appName}.py" ''
              import subprocess

              class Host:
                  def _run(self, cmd: str) -> subprocess.CompletedProcess[str]:
                      res = subprocess.run(
                          cmd,
                          shell=True,
                          stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,
                          text=True,
                      )
                      if res.stdout:
                          for line in res.stdout.splitlines():
                              print(f"host: | {line}", flush=True)
                      if res.stderr:
                          for line in res.stderr.splitlines():
                              print(f"host: ! {line}", flush=True)
                      return res

                  def execute(self, cmd: str) -> tuple[int, str]:
                      print(f"host: running command: {cmd}", flush=True)
                      res = self._run(cmd)
                      print(f"host: exit status {res.returncode}", flush=True)
                      return (res.returncode, res.stdout)

                  def succeed(self, cmd: str) -> str:
                      print(f"host: must succeed: {cmd}", flush=True)
                      res = self._run(cmd)
                      if res.returncode != 0:
                          raise AssertionError(
                              f"Command failed ({res.returncode}): {cmd}\n"
                              f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
                          )
                      return res.stdout

                  def fail(self, cmd: str) -> str:
                      print(f"host: must fail: {cmd}", flush=True)
                      res = self._run(cmd)
                      if res.returncode == 0:
                          raise AssertionError(
                              f"Command unexpectedly succeeded: {cmd}\n"
                              f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
                          )
                      return res.stdout

              host = Host()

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

              ${testDef.testScript}
            '';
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
                    pkgs.python3
                    pkgs.coreutils
                    pkgs.diffutils
                    pkgs.openssl
                    keyroostctl
                  ]
                  ++ extraPackages;
                  text = ''
                    if [ "''${CI:-}" != "true" ] || [ "''${GITHUB_ACTIONS:-}" != "true" ]; then
                      echo "ERROR: ${appName} is intended to run only on ephemeral GitHub Actions CI runners (CI=true and GITHUB_ACTIONS=true)." >&2
                      echo "Running it on a personal macOS machine will overwrite your nix-darwin generation, /etc/reader.conf, SmartCardServices drivers, and launchd services." >&2
                      exit 1
                    fi

                    tail_pid=""
                    cleanup() {
                      if [ -n "$tail_pid" ]; then
                        kill "$tail_pid" 2>/dev/null || true
                        wait "$tail_pid" 2>/dev/null || true
                      fi
                      if command -v gpgconf >/dev/null 2>&1; then
                        gpgconf --kill all 2>/dev/null || true
                      fi
                    }
                    trap cleanup EXIT

                    system="${self.darwinConfigurations.${appName}.system}"
                    # Back up pre-existing /etc files managed by nix-darwin (e.g. modified by install-nix-action)
                    # so nix-darwin's activation checks do not abort on the ephemeral runner.
                    while IFS= read -r -d "" f; do
                      rel="''${f#"$system/etc/"}"
                      if [ -e "/etc/$rel" ] && [ "$(readlink "/etc/$rel" || true)" != "/etc/static/$rel" ]; then
                        sudo mv "/etc/$rel" "/etc/$rel.before-nix-darwin"
                      fi
                    done < <(find -H "$system/etc" -type l -print0)
                    if [ -f /etc/profile ] && [ "$(readlink /etc/profile || true)" != "/etc/static/profile" ] && grep -q 'etc/profile.d/nix-daemon.sh' /etc/profile; then
                      sudo mv /etc/profile /etc/profile.before-nix-darwin
                    fi
                    sudo --preserve-env=PATH "$(command -v darwin-rebuild)" switch --flake "${self}#${appName}"

                    plist="/Library/LaunchDaemons/org.nixos.sftcrd.plist"
                    sock="/var/run/sftcrd/sftcrd.sock"
                    bundle="/usr/local/libexec/SmartCardServices/drivers/ifd-sftcrd.bundle"
                    info_plist="$bundle/Contents/Info.plist"

                    test -f "$plist"
                    sudo launchctl list org.nixos.sftcrd >/dev/null

                    # Restart sftcrd so consecutive e2e-* app runs on the same runner
                    # start with fresh in-memory card state even when the plist is unchanged.
                    sudo rm -f "$sock"
                    sudo launchctl kickstart -k system/org.nixos.sftcrd
                    sudo launchctl kickstart -k system/com.apple.ifdreader 2>/dev/null || sudo killall -SIGKILL com.apple.ifdreader 2>/dev/null || true

                    for _ in $(seq 1 50); do
                      if [ -S "$sock" ]; then
                        break
                      fi
                      sleep 0.2
                    done
                    test -S "$sock"

                    test -f "$info_plist"
                    plutil -lint "$info_plist" >/dev/null
                    test -f /etc/reader.conf

                    if [ -f /var/log/sftcrd.log ]; then
                      tail -n +1 -f /var/log/sftcrd.log &
                      tail_pid=$!
                    fi

                    ready=0
                    for _ in $(seq 1 30); do
                      if keyroostctl piv info --json >/dev/null 2>&1; then
                        ready=1
                        break
                      fi
                      sleep 0.5
                    done
                    if [ "$ready" -ne 1 ]; then
                      echo "Timed out waiting for SmartCardServices reader" >&2
                      system_profiler SPSmartCardsDataType >&2 || true
                      exit 1
                    fi

                    python3 ${testScript}
                  '';
                }
              );
            };
          }
        )
        (builtins.attrNames (builtins.readDir ../checks/${suite}))
    );
in
pkgs.lib.optionalAttrs (system == "aarch64-darwin") (
  (mkDarwinApps "piv" [ pkgs.yubico-piv-tool ])
  // (mkDarwinApps "pgp" [ pkgs.gnupg ])
)
