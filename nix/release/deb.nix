{
  pkgs,
  version,
  linuxBinaries,
}:
let
  inherit (pkgs.stdenv) hostPlatform;

  debArch =
    {
      x86_64-linux = "amd64";
      aarch64-linux = "arm64";
    }
    .${hostPlatform.system} or (throw "Unsupported system for .deb package: ${hostPlatform.system}");

  debName = "sftcrd_${version}_${debArch}.deb";

  readerConf = pkgs.writeText "sftcrd.conf" ''
    FRIENDLYNAME      "sftcrd"
    DEVICENAME        /run/sftcrd/sftcrd.sock
    LIBPATH           /usr/lib/pcsc/drivers/libsftcrd_ifd.so
    CHANNELID         1
  '';

  pcscdDropIn = pkgs.writeText "pcscd-sftcrd.conf" ''
    [Unit]
    After=sftcrd.socket
    Wants=sftcrd.socket

    [Service]
    SupplementaryGroups=sftcrd
    ReadWritePaths=-/run/sftcrd
  '';

  sysusersConf = pkgs.writeText "sftcrd-sysusers.conf" ''
    u sftcrd - "sftcrd virtual smartcard daemon"
  '';

  udevRules = pkgs.writeText "60-sftcrd.rules" ''
    KERNEL=="uhid", GROUP="sftcrd", MODE="0660"
    KERNEL=="hidraw*", SUBSYSTEM=="hidraw", KERNELS=="0003:1209:5F7C.*", TAG+="uaccess", MODE="0660"
  '';

  polkitRules = pkgs.writeText "50-sftcrd-pcscd.rules" ''
    polkit.addRule(function(action, subject) {
      if (action.id == "org.debian.pcsc-lite.access_pcsc") {
        return polkit.Result.YES;
      }
      if (action.id == "org.debian.pcsc-lite.access_card") {
        var reader = action.lookup("reader");
        if (reader && reader.indexOf("sftcrd") === 0) {
          return polkit.Result.YES;
        }
      }
    });
  '';

  defaultEnv = pkgs.writeText "sftcrd-default" ''
    # Extra arguments passed to `sftcrd pcscd` (e.g. --config /etc/sftcrd/config.toml --uhid)
    SFTCRD_ARGS=""
    RUST_LOG="info"
  '';

  sftcrdSocket = pkgs.writeText "sftcrd.socket" ''
    [Unit]
    Description=sftcrd PC/SC IFD Unix domain socket
    Before=pcscd.service

    [Socket]
    ListenStream=/run/sftcrd/sftcrd.sock
    SocketUser=sftcrd
    SocketGroup=sftcrd
    SocketMode=0660
    DirectoryMode=0755

    [Install]
    WantedBy=sockets.target
  '';

  sftcrdService = pkgs.writeText "sftcrd.service" ''
    [Unit]
    Description=sftcrd virtual smartcard daemon
    Requires=sftcrd.socket
    After=sftcrd.socket

    [Service]
    User=sftcrd
    Group=sftcrd
    Environment=RUST_LOG=info
    EnvironmentFile=-/etc/default/sftcrd
    ExecStart=/usr/bin/sftcrd pcscd --socket /run/sftcrd/sftcrd.sock $SFTCRD_ARGS
    Restart=on-failure

    [Install]
    WantedBy=multi-user.target
  '';

  postInstallScript = pkgs.writeText "postinstall.sh" ''
    #!/bin/sh
    set -e
    if command -v systemd-sysusers >/dev/null 2>&1; then
      systemd-sysusers /usr/lib/sysusers.d/sftcrd.conf || true
    fi
    if command -v udevadm >/dev/null 2>&1 && [ -d /run/udev ]; then
      udevadm control --reload-rules || true
      udevadm trigger --subsystem-match=misc --sysname-match=uhid || true
    fi
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl daemon-reload || true
      systemctl reset-failed sftcrd.socket >/dev/null 2>&1 || true
    fi
  '';

  preRemoveScript = pkgs.writeText "preremove.sh" ''
    #!/bin/sh
    set -e
    if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl disable --now sftcrd.service sftcrd.socket >/dev/null 2>&1 || true
    fi
  '';

  postRemoveScript = pkgs.writeText "postremove.sh" ''
    #!/bin/sh
    set -e
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl daemon-reload || true
    fi
  '';

  nfpmConfig = (pkgs.formats.yaml { }).generate "nfpm.yaml" {
    name = "sftcrd";
    arch = debArch;
    platform = "linux";
    inherit version;
    section = "utils";
    priority = "optional";
    maintainer = "Philippe Laflamme";
    description = "Software smartcard daemon (PIV, OpenPGP & FIDO2) and PC/SC-Lite IFD handler";
    homepage = "https://github.com/plaflamme/sftcrd";
    license = "Apache-2.0";
    depends = [ "pcscd" ];
    contents = [
      {
        src = "${linuxBinaries}/bin/sftcrd";
        dst = "/usr/bin/sftcrd";
        file_info.mode = 493; # 0755
      }
      {
        src = "${linuxBinaries}/lib/libsftcrd_ifd.so";
        dst = "/usr/lib/pcsc/drivers/libsftcrd_ifd.so";
        file_info.mode = 493; # 0755
      }
      {
        src = "${readerConf}";
        dst = "/etc/reader.conf.d/sftcrd.conf";
        type = "config|noreplace";
        file_info.mode = 420; # 0644
      }
      {
        src = "${defaultEnv}";
        dst = "/etc/default/sftcrd";
        type = "config|noreplace";
        file_info.mode = 420; # 0644
      }
      {
        src = "${sysusersConf}";
        dst = "/usr/lib/sysusers.d/sftcrd.conf";
        file_info.mode = 420; # 0644
      }
      {
        src = "${udevRules}";
        dst = "/usr/lib/udev/rules.d/60-sftcrd.rules";
        file_info.mode = 420; # 0644
      }
      {
        src = "${polkitRules}";
        dst = "/usr/share/polkit-1/rules.d/50-sftcrd-pcscd.rules";
        file_info.mode = 420; # 0644
      }
      {
        src = "${sftcrdSocket}";
        dst = "/usr/lib/systemd/system/sftcrd.socket";
        file_info.mode = 420; # 0644
      }
      {
        src = "${sftcrdService}";
        dst = "/usr/lib/systemd/system/sftcrd.service";
        file_info.mode = 420; # 0644
      }
      {
        src = "${pcscdDropIn}";
        dst = "/usr/lib/systemd/system/pcscd.service.d/sftcrd.conf";
        file_info.mode = 420; # 0644
      }
      {
        src = "${../../LICENSE}";
        dst = "/usr/share/doc/sftcrd/LICENSE";
        file_info.mode = 420; # 0644
      }
    ];
    scripts = {
      postinstall = "${postInstallScript}";
      preremove = "${preRemoveScript}";
      postremove = "${postRemoveScript}";
    };
  };
in
pkgs.stdenv.mkDerivation {
  pname = "sftcrd-deb";
  inherit version;

  dontUnpack = true;
  dontConfigure = true;
  dontFixup = true;
  doCheck = true;

  nativeBuildInputs = [
    pkgs.nfpm
    pkgs.dpkg
  ];

  buildPhase = ''
    runHook preBuild
    nfpm pkg --config "${nfpmConfig}" --packager deb --target "$TMPDIR/${debName}"
    runHook postBuild
  '';

  checkPhase = ''
    runHook preCheck
    deb="$TMPDIR/${debName}"
    dpkg-deb -I "$deb"
    contents="$(dpkg-deb -c "$deb")"
    printf '%s\n' "$contents"
    depends="$(dpkg-deb -f "$deb" Depends)"
    printf '%s\n' "$depends" | grep -q 'pcscd'
    printf '%s\n' "$contents" | grep -q './usr/bin/sftcrd'
    printf '%s\n' "$contents" | grep -q './usr/lib/pcsc/drivers/libsftcrd_ifd.so'
    printf '%s\n' "$contents" | grep -q './etc/reader.conf.d/sftcrd.conf'
    printf '%s\n' "$contents" | grep -q './etc/default/sftcrd'
    printf '%s\n' "$contents" | grep -q './usr/lib/sysusers.d/sftcrd.conf'
    printf '%s\n' "$contents" | grep -q './usr/lib/udev/rules.d/60-sftcrd.rules'
    printf '%s\n' "$contents" | grep -q './usr/share/polkit-1/rules.d/50-sftcrd-pcscd.rules'
    printf '%s\n' "$contents" | grep -q './usr/lib/systemd/system/sftcrd.socket'
    printf '%s\n' "$contents" | grep -q './usr/lib/systemd/system/sftcrd.service'
    printf '%s\n' "$contents" | grep -q './usr/lib/systemd/system/pcscd.service.d/sftcrd.conf'
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p "$out"
    install -m 0644 "$TMPDIR/${debName}" "$out/${debName}"
    runHook postInstall
  '';
}
