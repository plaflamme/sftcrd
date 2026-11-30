withSystem:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.sftcrd;

  configToml =
    if (cfg.config != null) then (pkgs.formats.toml { }).generate "sftcrd.toml" cfg.config else null;

  bundleVersion = cfg.ifdPackage.version or "0.1.0";

  infoPlist = pkgs.writeText "Info.plist" (
    lib.generators.toPlist { escape = true; } {
      CFBundleDevelopmentRegion = "English";
      CFBundleExecutable = "libsftcrd_ifd.dylib";
      CFBundleIdentifier = "org.sftcrd.ifd";
      CFBundleInfoDictionaryVersion = "6.0";
      CFBundleName = "sftcrd";
      CFBundlePackageType = "BNDL";
      CFBundleShortVersionString = bundleVersion;
      CFBundleVersion = bundleVersion;
      ifdCapabilities = "0x00000000";
      ifdProtocolSupport = "0x00000001";
      ifdManufacturerString = "sftcrd";
      ifdProductString = "sftcrd virtual smart card";
      ifdVendorID = map (d: d.vendorId) cfg.usbDevices;
      ifdProductID = map (d: d.productId) cfg.usbDevices;
      ifdFriendlyName = map (d: d.friendlyName) cfg.usbDevices;
    }
  );

  ifdBundle = pkgs.runCommand "ifd-sftcrd.bundle" { } ''
    mkdir -p "$out/Contents/MacOS"
    cp ${infoPlist} "$out/Contents/Info.plist"
    cp "${cfg.ifdPackage}/lib/libsftcrd_ifd.dylib" "$out/Contents/MacOS/libsftcrd_ifd.dylib"
  '';
in
{
  imports = [ (import ./common-options.nix withSystem) ];

  options.services.sftcrd = {
    usbDevices = lib.mkOption {
      type = lib.types.listOf (
        lib.types.submodule {
          options = {
            vendorId = lib.mkOption {
              type = lib.types.str;
              example = "0x05AC";
              description = ''
                USB vendor ID (hex string, e.g. `"0x05AC"`) matched by macOS
                SmartCardServices (`com.apple.ifdreader`) to load `ifd-sftcrd.bundle`.
              '';
            };

            productId = lib.mkOption {
              type = lib.types.str;
              example = "0x8242";
              description = ''
                USB product ID (hex string, e.g. `"0x8242"`) matched by macOS
                SmartCardServices (`com.apple.ifdreader`) to load `ifd-sftcrd.bundle`.
              '';
            };

            friendlyName = lib.mkOption {
              type = lib.types.str;
              default = "sftcrd";
              description = ''
                Reader friendly name reported by SmartCardServices for this USB match.
              '';
            };
          };
        }
      );
      default = [ ];
      description = ''
        USB device identifiers listed in `ifd-sftcrd.bundle/Contents/Info.plist`
        (`ifdVendorID`, `ifdProductID`, `ifdFriendlyName`) so macOS
        `com.apple.ifdreader` attaches the `sftcrd` IFD handler.
      '';
    };

    bundlePath = lib.mkOption {
      type = lib.types.str;
      default = "/usr/local/libexec/SmartCardServices/drivers/ifd-sftcrd.bundle";
      description = ''
        Destination path where `ifd-sftcrd.bundle` is installed for macOS
        SmartCardServices.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    launchd.daemons.sftcrd = {
      serviceConfig = {
        ProgramArguments = [
          "${cfg.package}/bin/sftcrd"
          "pcscd"
          "--socket"
          cfg.socket
        ]
        ++ lib.optionals (cfg.atr != null) [
          "--atr"
          cfg.atr
        ]
        ++ lib.optionals (configToml != null) [
          "--config"
          "${configToml}"
        ];
        EnvironmentVariables = {
          RUST_LOG = cfg.log-level;
        };
        RunAtLoad = true;
        KeepAlive = true;
        Umask = 0;
        StandardOutPath = "/var/log/sftcrd.log";
        StandardErrorPath = "/var/log/sftcrd.log";
      };
    };

    system.activationScripts.postActivation.text = lib.mkAfter ''
      mkdir -p ${lib.escapeShellArg (dirOf cfg.socket)}
      mkdir -p ${lib.escapeShellArg (dirOf cfg.bundlePath)}
      rm -rf ${lib.escapeShellArg cfg.bundlePath}
      cp -RL ${ifdBundle} ${lib.escapeShellArg cfg.bundlePath}
      launchctl kickstart -k system/com.apple.ifdreader 2>/dev/null || killall -SIGKILL com.apple.ifdreader 2>/dev/null || true
    '';
  };
}
