withSystem:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.sftcrd;
in
{
  imports = [ (import ./common-options.nix withSystem) ];

  options.services.sftcrd = {
    mode = lib.mkOption {
      type = lib.types.enum [
        "pcscd"
        "vpcd"
      ];
      default = "pcscd";
      description = ''
        Transport mode used to connect `sftcrd` to `pcscd`.

        - `"pcscd"`: Direct `pcscd` connection via `libsftcrd_ifd.so` over a Unix
          domain socket (does not require `vsmartcard-vpcd`).
        - `"vpcd"`: TCP connection via `services.vsmartcard-vpcd`.
      '';
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 35963;
      description = ''
        Port number sftcrd will listen on for connections from vpcd when
        `mode = "vpcd"`.
      '';
    };

    hostname = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1";
      description = ''
        Hostname or IP address sftcrd will listen on for connections from vpcd
        when `mode = "vpcd"`.
      '';
    };

    uhid.enable = lib.mkEnableOption ''
      exposing the FIDO2 authenticator as a virtual USB HID device via
      `/dev/uhid` (`--uhid`, Linux / NixOS only)
    '';
  };

  config =
    let
      configToml =
        if (cfg.config != null) then (pkgs.formats.toml { }).generate "sftcrd.toml" cfg.config else null;
      commonArgs =
        lib.optionalString (cfg.atr != null) " --atr ${cfg.atr}"
        + lib.optionalString (configToml != null) " --config ${configToml}"
        + lib.optionalString cfg.uhid.enable " --uhid";
    in
    lib.mkIf cfg.enable (
      lib.mkMerge [
        {
          services.pcscd.enable = true;

          systemd.services.sftcrd = {
            wantedBy = [ "multi-user.target" ];
            serviceConfig = {
              Environment = "RUST_LOG=${cfg.log-level}";
            };
          };
        }

        (lib.mkIf cfg.uhid.enable {
          boot.kernelModules = [ "uhid" ];

          systemd.services.sftcrd.serviceConfig.DeviceAllow = [ "/dev/uhid rw" ];

          services.udev.extraRules = ''
            KERNEL=="hidraw*", SUBSYSTEM=="hidraw", KERNELS=="0003:1209:5F7C.*", TAG+="uaccess", MODE="0660"
          '';
        })

        (lib.mkIf (cfg.mode == "pcscd") {
          services.pcscd.readerConfigs = [
            ''
              FRIENDLYNAME      "sftcrd"
              DEVICENAME        ${cfg.socket}
              LIBPATH           ${cfg.ifdPackage}/lib/libsftcrd_ifd.so
              CHANNELID         1
            ''
          ];

          systemd.sockets.sftcrd = {
            description = "sftcrd PC/SC IFD Unix domain socket";
            wantedBy = [ "sockets.target" ];
            before = [ "pcscd.service" ];
            socketConfig = {
              ListenStream = cfg.socket;
              SocketGroup = "pcscd";
              SocketMode = "0660";
              DirectoryMode = "0755";
            };
          };

          systemd.services.sftcrd = {
            requires = [ "sftcrd.socket" ];
            after = [ "sftcrd.socket" ];
            serviceConfig.ExecStart = "${cfg.package}/bin/sftcrd pcscd --socket ${cfg.socket}${commonArgs}";
          };

          systemd.services.pcscd = {
            after = [ "sftcrd.socket" ];
            wants = [ "sftcrd.socket" ];
            environment.RUST_LOG = "sftcrd_ifd=${cfg.log-level}";
            serviceConfig.ReadWritePaths = [ "-${dirOf cfg.socket}" ];
          };
        })

        (lib.mkIf (cfg.mode == "vpcd") {
          services.vsmartcard-vpcd = {
            enable = true;
            port = cfg.port;
            hostname = cfg.hostname;
          };

          systemd.services.sftcrd.serviceConfig.ExecStart =
            "${cfg.package}/bin/sftcrd vpcd --port ${toString cfg.port} --host ${cfg.hostname}${commonArgs}";
        })
      ]
    );
}
