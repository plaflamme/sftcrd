withSystem:
{
  lib,
  pkgs,
  ...
}:
{
  key = ./common-options.nix;

  options.services.sftcrd = {
    enable = lib.mkEnableOption "A configurable software-based smart card";

    package = lib.mkOption {
      type = lib.types.package;
      default = withSystem pkgs.stdenv.hostPlatform.system (
        sysContext: sysContext.config.packages.sftcrd
      );
      defaultText = lib.literalMD "packages.sftcrd from this flake";
      description = ''
        The package used by the sftcrd service.
      '';
    };

    ifdPackage = lib.mkOption {
      type = lib.types.package;
      default = withSystem pkgs.stdenv.hostPlatform.system (
        sysContext: sysContext.config.packages.sftcrd-ifd
      );
      defaultText = lib.literalMD "packages.sftcrd-ifd from this flake";
      description = ''
        The `sftcrd-ifd` PC/SC-Lite [IFD Handler](https://pcsclite.apdu.fr/api/group__IFDHandler.html#details)
        package loaded by the system PC/SC daemon.
      '';
    };

    socket = lib.mkOption {
      type = lib.types.str;
      default =
        if pkgs.stdenv.hostPlatform.isDarwin then
          "/var/run/sftcrd/sftcrd.sock"
        else
          "/run/sftcrd/sftcrd.sock";
      defaultText = lib.literalMD ''`"/var/run/sftcrd/sftcrd.sock"` on Darwin, `"/run/sftcrd/sftcrd.sock"` on Linux'';
      description = ''
        Unix domain socket path used by `sftcrd pcscd` and `sftcrd-ifd`.
      '';
    };

    atr = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "3BFD1300008131FE158073C021C057597562694B657940";
      description = ''
        ATR presented to PC/SC clients, as a hex string.
      '';
    };

    log-level = lib.mkOption {
      default = "info";
      type = lib.types.enum [
        "trace"
        "debug"
        "info"
        "warn"
        "error"
      ];
      description = "Set the log level";
    };

    config = lib.mkOption {
      type = lib.types.nullOr lib.types.toml;
      default = null;
      description = ''
        TOML configuration to initialize the card state.
      '';
      example = lib.literalExpression ''
        {
          serial = 12345;

          piv.slots = {
            "9a".key = "p256";
            "9c" = {
              key = '''
                -----BEGIN PRIVATE KEY-----
                MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgYMU8CVjfJeB+70ru
                /NHmQO6CQSZFQmisQ79g//CB/4WhRANCAATHXXM5uR7Wo+zCW1bycqXoqy/9wRVQ
                v75NJ4SWaIbfBJB1wobcA3M3qcIhRgtE3dxX3MX9yxFBcF7JQ6X/bLfI
                -----END PRIVATE KEY-----
              ''';
              pin_policy = "never";
            };
          };

          fido = {
            pin = "123456";
            min_pin_length = 4;
            user_presence = "accept";
          };
        };
      '';
    };
  };
}
