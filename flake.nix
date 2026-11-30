{
  nixConfig = {
    extra-substituters = [ "https://sftcrd.cachix.org" ];
    extra-trusted-public-keys = [
      "sftcrd.cachix.org-1:78q7W+VdLfgWcJqL8VxpjzzRxnacO9HA68mgwR880sE="
    ];
  };
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    rust-flake = {
      url = "github:juspay/rust-flake";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.rust-overlay.follows = "rust-overlay";
    };
    keyroost = {
      url = "github:framefilter/keyroost/v0.16.0";
      inputs.flake-parts.follows = "flake-parts";
    };
    nix-darwin = {
      url = "github:nix-darwin/nix-darwin/master";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    inputs@{ flake-parts, keyroost, nix-darwin, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } (
      { withSystem, ... }:
      let
        nixosModule = import ./nix/module.nix withSystem;
        darwinModule = import ./nix/darwin-module.nix withSystem;
      in
      {

        systems = [
          "x86_64-linux"
          "aarch64-linux"
          "aarch64-darwin"
        ];

        imports = [
          inputs.rust-flake.flakeModules.default
          inputs.rust-flake.flakeModules.nixpkgs
        ];

        flake = {
          nixosModules.sftcrd = nixosModule;
          darwinModules.sftcrd = darwinModule;
          darwinConfigurations.test-host = (
            import ./nix/checks/darwin.nix {
              inherit darwinModule nix-darwin;
              keyroostctl = keyroost.packages.aarch64-darwin.keyroostctl;
            }
          ).config;
        };

        perSystem =
          {
            config,
            system,
            pkgs,
            ...
          }@psArgs:
          let
            keyroostctl = keyroost.packages.${system}.keyroostctl;
            eval = pkgs.lib.evalModules {
              modules = [
                nixosModule
                darwinModule
                { _module.check = false; }
              ];
            };
            optionsDoc = pkgs.nixosOptionsDoc { options = eval.options; };
            craneLib = config.rust-project.crane-lib;
            src = config.rust-project.src;
            sftcrd = config.packages.sftcrd;
            rustdoc = craneLib.cargoDoc (
              config.rust-project.crates.sftcrd.crane.args
              // {
                inherit src;
                pname = "sftcrd-rustdoc";
                cargoArtifacts = craneLib.buildDepsOnly (
                  config.rust-project.crates.sftcrd.crane.args
                  // {
                    inherit src;
                    pname = "sftcrd-rustdoc-deps";
                  }
                );
                cargoDocExtraArgs = "--workspace --no-deps";
                RUSTDOCFLAGS = "-Z unstable-options --enable-index-page";
              }
            );
          in
          {

            packages = {
              default = sftcrd;
              docs = pkgs.callPackage ./nix/docs.nix {
                inherit optionsDoc sftcrd rustdoc;
              };
            };

            checks =
              let
                ctx = psArgs // {
                  inherit
                    nixosModule
                    darwinModule
                    nix-darwin
                    keyroostctl
                    ;
                  self = inputs.self;
                };
              in
              { } // (import ./nix/checks ctx) // (removeAttrs config.packages [ "default" ]);

            apps = pkgs.lib.optionalAttrs (system == "aarch64-darwin") {
              e2e-darwin = {
                type = "app";
                program = pkgs.lib.getExe (
                  pkgs.writeShellApplication {
                    name = "e2e-darwin";
                    runtimeInputs = [
                      nix-darwin.packages.${system}.darwin-rebuild
                      pkgs.jq
                    ];
                    text = ''
                      dump_log() {
                        if [ -f /var/log/sftcrd.log ]; then
                          echo "--- /var/log/sftcrd.log ---" >&2
                          cat /var/log/sftcrd.log >&2
                        fi
                      }
                      trap dump_log ERR

                      system="${inputs.self.darwinConfigurations.test-host.system}"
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
                      sudo --preserve-env=PATH "$(command -v darwin-rebuild)" switch --flake "${inputs.self}#test-host"

                      plist="/Library/LaunchDaemons/org.nixos.sftcrd.plist"
                      sock="/var/run/sftcrd/sftcrd.sock"
                      bundle="/usr/local/libexec/SmartCardServices/drivers/ifd-sftcrd.bundle"
                      info_plist="$bundle/Contents/Info.plist"

                      test -f "$plist"
                      sudo launchctl list org.nixos.sftcrd >/dev/null
                      echo "OK: $plist exists and org.nixos.sftcrd is loaded"

                      for _ in $(seq 1 50); do
                        if [ -S "$sock" ]; then
                          break
                        fi
                        sleep 0.2
                      done
                      test -S "$sock"
                      echo "OK: socket ready at $sock"

                      test -f "$info_plist"
                      plutil -lint "$info_plist"
                      echo "OK: $info_plist passed plutil -lint"

                      sudo tee /etc/reader.conf >/dev/null <<EOF
                      FRIENDLYNAME "sftcrd"
                      DEVICENAME   $sock
                      LIBPATH      $bundle
                      CHANNELID    1
                      EOF
                      sudo launchctl kickstart -k system/com.apple.ifdreader || true

                      sw_bin="/run/current-system/sw/bin"
                      piv_info=""
                      for _ in $(seq 1 30); do
                        if piv_info=$("$sw_bin/keyroostctl" piv info --json 2>/dev/null); then
                          break
                        fi
                        sleep 0.5
                      done
                      if [ -z "$piv_info" ]; then
                        echo "Timed out waiting for SmartCardServices reader" >&2
                        system_profiler SPSmartCardsDataType >&2 || true
                        exit 1
                      fi
                      serial=$(jq -r '.serial' <<<"$piv_info")
                      test "$serial" = "12345"
                      echo "OK: keyroostctl piv info -> serial=$serial"

                      pgp_info=$("$sw_bin/keyroostctl" openpgp info --json)
                      jq -e '.serial == "00003039" and .key_present_sig == true' <<<"$pgp_info" >/dev/null
                      echo "OK: keyroostctl openpgp info -> serial=00003039"

                      piv_status=$("$sw_bin/yubico-piv-tool" -r sftcrd -a status)
                      grep -q "12345" <<<"$piv_status"
                      echo "OK: yubico-piv-tool -r sftcrd -a status -> 12345"

                      echo "ALL DARWIN SMOKE TESTS PASSED"
                    '';
                  }
                );
              };
            };

            devShells.default = config.devShells.rust;
          };
      }
    );
}
