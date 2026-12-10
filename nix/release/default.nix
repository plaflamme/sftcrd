{
  lib,
  pkgs,
  craneLib,
  src,
  sftcrd,
  sftcrd-ifd,
  rustToolchain,
}:
let
  cargoToml = builtins.fromTOML (builtins.readFile ../../Cargo.toml);
  version = cargoToml.workspace.package.version;
  inherit (pkgs.stdenv) hostPlatform;
  inherit (hostPlatform) isLinux isDarwin;

  targetTriple =
    {
      x86_64-linux = "x86_64-unknown-linux-gnu";
      aarch64-linux = "aarch64-unknown-linux-gnu";
      aarch64-darwin = "aarch64-apple-darwin";
    }
    .${hostPlatform.system} or (throw "Unsupported system for release artifacts: ${hostPlatform.system}");

  releaseDir = "sftcrd-${version}-${targetTriple}";
  tarballName = "${releaseDir}.tar.gz";

  ifdSymbols = [
    "IFDHCreateChannelByName"
    "IFDHCreateChannel"
    "IFDHCloseChannel"
    "IFDHGetCapabilities"
    "IFDHSetCapabilities"
    "IFDHSetProtocolParameters"
    "IFDHPowerICC"
    "IFDHTransmitToICC"
    "IFDHControl"
    "IFDHICCPresence"
  ];

  linuxBinaries = import ./linux-binaries.nix {
    inherit
      lib
      pkgs
      craneLib
      src
      rustToolchain
      version
      ifdSymbols
      ;
  };
in
if isLinux then
  {
    release-tarball = import ./tarball-linux.nix {
      inherit
        pkgs
        version
        releaseDir
        tarballName
        linuxBinaries
        ;
    };
    deb = import ./deb.nix {
      inherit
        pkgs
        version
        linuxBinaries
        ;
    };
  }
else if isDarwin then
  {
    release-tarball = import ./tarball-darwin.nix {
      inherit
        lib
        pkgs
        version
        releaseDir
        tarballName
        ifdSymbols
        sftcrd
        sftcrd-ifd
        ;
    };
  }
else
  throw "Unsupported platform for release artifacts: ${hostPlatform.system}"
