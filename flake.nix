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
      inputs.nixpkgs.follows = "nixpkgs";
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
          darwinConfigurations = import ./nix/checks/darwin.nix {
            inherit darwinModule nix-darwin;
            lib = inputs.nixpkgs.lib;
          };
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
            releasePackages = import ./nix/release.nix {
              inherit (pkgs) lib;
              inherit
                pkgs
                craneLib
                src
                sftcrd
                ;
              sftcrd-ifd = config.packages.sftcrd-ifd;
              rustToolchain = config.rust-project.toolchain;
            };
          in
          {

            packages = {
              default = sftcrd;
              docs = pkgs.callPackage ./nix/docs.nix {
                inherit optionsDoc sftcrd rustdoc;
              };
            }
            // releasePackages;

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

            apps = import ./nix/apps (
              psArgs
              // {
                inherit
                  nixosModule
                  darwinModule
                  nix-darwin
                  keyroostctl
                  ;
                self = inputs.self;
              }
            );

            devShells.default = config.devShells.rust.overrideAttrs (old: {
              nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [
                pkgs.release-plz
              ];
            });
          };
      }
    );
}
