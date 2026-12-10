# NixOS

Enable `services.sftcrd` in your NixOS configuration. Typically, this would not be added to an actual host's configuration, but rather a NixOS VM used during tests. Refer to the flake's own `e2e` checks for examples.

By default (`mode = "pcscd"`), the module configures `services.pcscd` with `libsftcrd_ifd.so` and a socket-activated `sftcrd.socket` / `sftcrd.service` — no `vsmartcard-vpcd` required:

```nix
{
  inputs = {
    sftcrd.url = "github:plaflamme/sftcrd";
  };
  outputs = { sftcrd, ... }: {
    nixosConfigurations.my-host = {
      imports = [
        sftcrd.nixosModules.sftcrd
      ];
      services.sftcrd = {
        enable = true;
        # mode = "pcscd"; # default (direct pcscd over Unix socket); or "vpcd" for VSmartCard TCP
        # uhid.enable = true; # also expose FIDO2 as a virtual USB HID device (/dev/hidraw*)

        # Optionally configure the card's initial state
        config = {
          serial = 12345;

          piv.slots."9a" = {
            key = ''
              -----BEGIN PRIVATE KEY-----
              MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgYMU8CVjfJeB+70ru
              /NHmQO6CQSZFQmisQ79g//CB/4WhRANCAATHXXM5uR7Wo+zCW1bycqXoqy/9wRVQ
              v75NJ4SWaIbfBJB1wobcA3M3qcIhRgtE3dxX3MX9yxFBcF7JQ6X/bLfI
              -----END PRIVATE KEY-----
            '';
          };

          pgp = {
            name = "Doe<<Jane";
            slots.sign.key = "ed25519";
          };

          fido = {
            pin = "123456";
          };
        };
      };
    };
  };
}
```

## Transport Options

- **VSmartCard (`vpcd`)**: Set `services.sftcrd.mode = "vpcd";` to enable `services.vsmartcard-vpcd` and run `sftcrd vpcd` over TCP instead of the direct IFD Unix socket.
- **Virtual USB HID FIDO2 (`uhid`)**: Set `services.sftcrd.uhid.enable = true;` to also expose the FIDO2 authenticator as a virtual USB HID device (`/dev/hidraw*`) for `libfido2` and OpenSSH `sk-*` keys. This loads the `uhid` kernel module, passes `--uhid` to `sftcrd`, starts `sftcrd.service` at boot, and installs a udev rule (`TAG+="uaccess"`, `MODE="0660"`) for the virtual device.

Refer to the [NixOS Module Options](../options-nixos.md) and the [Configuration Reference](../config.md) for all available settings.

## Verifying via PC/SC

Once `sftcrd` is running, interact with it through PC/SC:

```bash
$ nix shell nixpkgs#opensc --command opensc-tool -l
# Detected readers (pcsc)
Nr.  Card  Features  Name
0    Yes             sftcrd 00 00
```

```bash
$ nix shell nixpkgs#opensc --command opensc-tool -r "sftcrd 00 00" -a
3b:fd:13:00:00:81:31:fe:15:80:73:c0:21:c0:57:59:75:62:69:4b:65:79:40
```

```bash
$ nix shell nixpkgs#yubico-piv-tool --command yubico-piv-tool -r "sftcrd" -a status
Version:        5.7.4
Serial Number:  12345
CHUID:  No data available
CCC:    No data available
All non-listed slots are empty
PIN tries left: 5
```

```bash
$ gpg --card-status
```
