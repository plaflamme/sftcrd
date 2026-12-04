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
  cargoToml = builtins.fromTOML (builtins.readFile ../Cargo.toml);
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

  debArch =
    {
      x86_64-linux = "amd64";
      aarch64-linux = "arm64";
    }
    .${hostPlatform.system} or null;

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

  # Portable Linux binaries:
  # - sftcrd daemon: statically linked with musl via cargo-zigbuild
  # - libsftcrd_ifd.so: dynamically linked against glibc 2.31 via cargo-zigbuild
  #   with Nix RPATH/RUNPATH stripped via patchelf
  linuxBinaries =
    let
      arch = hostPlatform.parsed.cpu.name;
      muslTarget = "${arch}-unknown-linux-musl";
      gnuTarget = "${arch}-unknown-linux-gnu";
      glibcFloor = "2.31";

      portableToolchain = rustToolchain.override {
        targets = [
          muslTarget
          gnuTarget
        ];
      };

      cargoVendorDir = craneLib.vendorCargoDeps { inherit src; };
    in
    pkgs.stdenv.mkDerivation {
      pname = "sftcrd-portable-linux";
      inherit version src;

      nativeBuildInputs = [
        portableToolchain
        pkgs.cargo-zigbuild
        pkgs.zig
        pkgs.patchelf
        pkgs.binutils
      ];

      dontConfigure = true;
      dontFixup = true;
      doCheck = true;

      buildPhase = ''
        runHook preBuild

        export HOME="$TMPDIR/home"
        export CARGO_HOME="$TMPDIR/cargo-home"
        export XDG_CACHE_HOME="$TMPDIR/xdg-cache"
        export ZIG_GLOBAL_CACHE_DIR="$TMPDIR/zig-global-cache"
        export ZIG_LOCAL_CACHE_DIR="$TMPDIR/zig-local-cache"
        mkdir -p "$HOME" "$CARGO_HOME" "$XDG_CACHE_HOME" "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR"

        cp "${cargoVendorDir}/config.toml" "$CARGO_HOME/config.toml"

        echo "Building static musl sftcrd (${muslTarget})..."
        RUSTFLAGS="-C target-feature=+crt-static" \
          cargo zigbuild --release --frozen --offline \
            --target "${muslTarget}" \
            -p sftcrd --bin sftcrd

        echo "Building portable glibc ${glibcFloor} libsftcrd_ifd.so (${gnuTarget}.${glibcFloor})..."
        cargo zigbuild --release --frozen --offline \
          --target "${gnuTarget}.${glibcFloor}" \
          -p sftcrd-ifd

        stage="$TMPDIR/stage"
        mkdir -p "$stage/bin" "$stage/lib"

        install -m 0755 "target/${muslTarget}/release/sftcrd" "$stage/bin/sftcrd"
        install -m 0755 "target/${gnuTarget}/release/libsftcrd_ifd.so" "$stage/lib/libsftcrd_ifd.so"
        patchelf --remove-rpath "$stage/lib/libsftcrd_ifd.so"

        runHook postBuild
      '';

      checkPhase = ''
        runHook preCheck

        stage="$TMPDIR/stage"
        bin="$stage/bin/sftcrd"
        so="$stage/lib/libsftcrd_ifd.so"

        echo "Verifying static musl binary: $bin"
        if readelf -l "$bin" | grep -q 'INTERP'; then
          echo "ERROR: $bin has an INTERP segment (expected static musl binary)" >&2
          readelf -l "$bin" >&2
          exit 1
        fi
        if readelf -d "$bin" 2>/dev/null | grep -q '(NEEDED)'; then
          echo "ERROR: $bin has NEEDED shared library entries (expected static musl binary)" >&2
          readelf -d "$bin" >&2
          exit 1
        fi
        if readelf -d "$bin" 2>/dev/null | grep -q '/nix/store'; then
          echo "ERROR: $bin references /nix/store in dynamic section" >&2
          readelf -d "$bin" >&2
          exit 1
        fi

        echo "Verifying portable shared library: $so"
        dynamic_info="$(readelf -d "$so")"
        if printf '%s\n' "$dynamic_info" | grep -qE '\((RPATH|RUNPATH)\)'; then
          echo "ERROR: $so still contains RPATH/RUNPATH:" >&2
          printf '%s\n' "$dynamic_info" >&2
          exit 1
        fi
        if printf '%s\n' "$dynamic_info" | grep -q '/nix/store'; then
          echo "ERROR: $so references /nix/store:" >&2
          printf '%s\n' "$dynamic_info" >&2
          exit 1
        fi

        needed_libs="$(printf '%s\n' "$dynamic_info" | sed -n 's/.*(NEEDED).*Shared library: \[\(.*\)\]/\1/p')"
        echo "NEEDED libraries for $so:"
        printf '  %s\n' $needed_libs
        for libname in $needed_libs; do
          case "$libname" in
            libc.so.6|libgcc_s.so.1|libm.so.6|libpthread.so.0|libdl.so.2|librt.so.1|ld-linux-*.so.*)
              ;;
            *)
              echo "ERROR: unexpected NEEDED library in $so: $libname" >&2
              exit 1
              ;;
          esac
        done

        glibc_versions="$(readelf --version-info "$so" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sort -u || true)"
        echo "GLIBC symbol versions required by $so:"
        for gv in $glibc_versions; do
          ver="''${gv#GLIBC_}"
          echo "  $gv"
          highest="$(printf '%s\n%s\n' "${glibcFloor}" "$ver" | sort -V | tail -n1)"
          if [ "$highest" != "${glibcFloor}" ]; then
            echo "ERROR: $so requires $gv which exceeds floor GLIBC_${glibcFloor}" >&2
            exit 1
          fi
        done

        defined_syms="$(nm -D --defined-only "$so" | awk '{print $NF}')"
        for sym in ${lib.escapeShellArgs ifdSymbols}; do
          if ! printf '%s\n' "$defined_syms" | grep -qx "$sym"; then
            echo "ERROR: required IFD Handler v3 symbol missing from $so: $sym" >&2
            exit 1
          fi
        done

        echo "All Linux portability checks passed."
        runHook postCheck
      '';

      installPhase = ''
        runHook preInstall

        mkdir -p "$out/bin" "$out/lib"
        install -m 0755 "$TMPDIR/stage/bin/sftcrd" "$out/bin/sftcrd"
        install -m 0755 "$TMPDIR/stage/lib/libsftcrd_ifd.so" "$out/lib/libsftcrd_ifd.so"

        runHook postInstall
      '';
    };

  linuxTarball = pkgs.stdenv.mkDerivation {
    pname = "sftcrd-release-tarball";
    inherit version;

    dontUnpack = true;
    dontConfigure = true;
    dontFixup = true;

    nativeBuildInputs = [
      pkgs.gnutar
      pkgs.gzip
    ];

    installPhase = ''
      runHook preInstall

      stage="$TMPDIR/stage/${releaseDir}"
      mkdir -p "$stage/bin" "$stage/lib"
      install -m 0755 "${linuxBinaries}/bin/sftcrd" "$stage/bin/sftcrd"
      install -m 0755 "${linuxBinaries}/lib/libsftcrd_ifd.so" "$stage/lib/libsftcrd_ifd.so"
      install -m 0644 "${../LICENSE}" "$stage/LICENSE"
      install -m 0644 "${../README.md}" "$stage/README.md"

      mkdir -p "$out"
      tar \
        --sort=name \
        --mtime=@0 \
        --owner=0 \
        --group=0 \
        --numeric-owner \
        -cf - \
        -C "$TMPDIR/stage" \
        "${releaseDir}" \
        | gzip -n > "$out/${tarballName}"

      runHook postInstall
    '';
  };

  linuxDeb =
    let
      debName = "sftcrd_${version}_${debArch}.deb";
      readerConf = pkgs.writeText "sftcrd.conf" ''
        FRIENDLYNAME      "sftcrd"
        DEVICENAME        /run/sftcrd/sftcrd.sock
        LIBPATH           /usr/lib/pcsc/drivers/libsftcrd_ifd.so
        CHANNELID         1
      '';
      pcscdDropIn = pkgs.writeText "pcscd-sftcrd.conf" ''
        [Service]
        ReadWritePaths=-/run/sftcrd
      '';
      postInstallScript = pkgs.writeText "postinstall.sh" ''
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
        description = "Software smartcard daemon (PIV & OpenPGP) and PC/SC-Lite IFD handler";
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
            src = "${pcscdDropIn}";
            dst = "/usr/lib/systemd/system/pcscd.service.d/sftcrd.conf";
            file_info.mode = 420; # 0644
          }
          {
            src = "${../LICENSE}";
            dst = "/usr/share/doc/sftcrd/LICENSE";
            file_info.mode = 420; # 0644
          }
        ];
        scripts = {
          postinstall = "${postInstallScript}";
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
        printf '%s\n' "$contents" | grep -q './usr/lib/systemd/system/pcscd.service.d/sftcrd.conf'
        runHook postCheck
      '';

      installPhase = ''
        runHook preInstall
        mkdir -p "$out"
        install -m 0644 "$TMPDIR/${debName}" "$out/${debName}"
        runHook postInstall
      '';
    };

  # macOS portable build:
  # - Packages sftcrd binary and ifd-sftcrd.bundle with Info.plist metadata
  #   matching nix/darwin-module.nix
  # - Rewrites libsftcrd_ifd.dylib install_name to @rpath/libsftcrd_ifd.dylib
  #   and re-signs ad-hoc for Apple Silicon
  darwinTarball =
    let
      infoPlist = pkgs.writeText "Info.plist" (
        lib.generators.toPlist { escape = true; } {
          CFBundleDevelopmentRegion = "English";
          CFBundleExecutable = "libsftcrd_ifd.dylib";
          CFBundleIdentifier = "org.sftcrd.ifd";
          CFBundleInfoDictionaryVersion = "6.0";
          CFBundleName = "sftcrd";
          CFBundlePackageType = "BNDL";
          CFBundleShortVersionString = version;
          CFBundleVersion = version;
          ifdCapabilities = "0x00000000";
          ifdProtocolSupport = "0x00000001";
          ifdManufacturerString = "sftcrd";
          ifdProductString = "sftcrd virtual smart card";
        }
      );
    in
    pkgs.stdenv.mkDerivation {
      pname = "sftcrd-release-tarball";
      inherit version;

      dontUnpack = true;
      dontConfigure = true;
      dontFixup = true;
      doCheck = true;

      nativeBuildInputs = [
        pkgs.darwin.cctools
        pkgs.darwin.sigtool
        pkgs.libxml2.bin
        pkgs.gnutar
        pkgs.gzip
      ];

      buildPhase = ''
        runHook preBuild

        stage_root="$TMPDIR/stage"
        stage="$stage_root/${releaseDir}"
        bundle="$stage/lib/ifd-sftcrd.bundle"
        mkdir -p "$stage/bin" "$bundle/Contents/MacOS"

        install -m 0755 "${sftcrd}/bin/sftcrd" "$stage/bin/sftcrd"
        install -m 0755 "${sftcrd-ifd}/lib/libsftcrd_ifd.dylib" "$bundle/Contents/MacOS/libsftcrd_ifd.dylib"
        install -m 0644 "${infoPlist}" "$bundle/Contents/Info.plist"
        install -m 0644 "${../LICENSE}" "$stage/LICENSE"
        install -m 0644 "${../README.md}" "$stage/README.md"

        bin="$stage/bin/sftcrd"
        dylib="$bundle/Contents/MacOS/libsftcrd_ifd.dylib"
        for target_file in "$bin" "$dylib"; do
          while IFS= read -r dep; do
            case "$dep" in
              /nix/store/*/lib/libiconv.2.dylib)
                install_name_tool -change "$dep" /usr/lib/libiconv.2.dylib "$target_file"
                ;;
            esac
          done < <(otool -L "$target_file" | tail -n +2 | awk '{print $1}')
        done
        install_name_tool -id @rpath/libsftcrd_ifd.dylib "$dylib"
        codesign -f -s - "$bin" "$dylib"

        runHook postBuild
      '';

      checkPhase = ''
        runHook preCheck

        stage="$TMPDIR/stage/${releaseDir}"
        bin="$stage/bin/sftcrd"
        dylib="$stage/lib/ifd-sftcrd.bundle/Contents/MacOS/libsftcrd_ifd.dylib"
        plist="$stage/lib/ifd-sftcrd.bundle/Contents/Info.plist"

        for target_file in "$bin" "$dylib"; do
          echo "Verifying Mach-O dependencies: $target_file"
          if otool -L "$target_file" | grep -q '/nix/store'; then
            echo "ERROR: $target_file references /nix/store in otool -L:" >&2
            otool -L "$target_file" >&2
            exit 1
          fi
          if otool -D "$target_file" | grep -q '/nix/store'; then
            echo "ERROR: $target_file references /nix/store in otool -D:" >&2
            otool -D "$target_file" >&2
            exit 1
          fi
        done

        install_name="$(otool -D "$dylib" | tail -n +2 | tr -d '[:space:]')"
        if [ "$install_name" != "@rpath/libsftcrd_ifd.dylib" ]; then
          echo "ERROR: unexpected install_name for $dylib: $install_name" >&2
          exit 1
        fi

        defined_syms="$(nm -gU "$dylib" | awk '{print $NF}')"
        for sym in ${lib.escapeShellArgs ifdSymbols}; do
          if ! printf '%s\n' "$defined_syms" | grep -qx "_$sym"; then
            echo "ERROR: required IFD Handler v3 symbol missing from $dylib: _$sym" >&2
            exit 1
          fi
        done

        echo "Verifying Info.plist: $plist"
        xmllint --noout "$plist"
        if command -v plutil >/dev/null 2>&1; then
          plutil -lint "$plist"
        fi

        echo "All macOS portability checks passed."
        runHook postCheck
      '';

      installPhase = ''
        runHook preInstall

        mkdir -p "$out"
        tar \
          --sort=name \
          --mtime=@0 \
          --owner=0 \
          --group=0 \
          --numeric-owner \
          -cf - \
          -C "$TMPDIR/stage" \
          "${releaseDir}" \
          | gzip -n > "$out/${tarballName}"

        runHook postInstall
      '';
    };
in
if isLinux then
  {
    release-tarball = linuxTarball;
    deb = linuxDeb;
  }
else if isDarwin then
  {
    release-tarball = darwinTarball;
  }
else
  throw "Unsupported platform for release artifacts: ${hostPlatform.system}"
