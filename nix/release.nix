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
    .${hostPlatform.system} or (throw "Unsupported system for release-tarball: ${hostPlatform.system}");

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

  # Linux portable build:
  # - sftcrd daemon: statically linked with musl via cargo-zigbuild
  # - libsftcrd_ifd.so: dynamically linked against glibc 2.31 via cargo-zigbuild
  #   with Nix RPATH/RUNPATH stripped via patchelf
  linuxDerivation =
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
      pname = "sftcrd-release-tarball";
      inherit version src;

      nativeBuildInputs = [
        portableToolchain
        pkgs.cargo-zigbuild
        pkgs.zig
        pkgs.patchelf
        pkgs.binutils
        pkgs.gnutar
        pkgs.gzip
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

        stage_root="$TMPDIR/stage"
        stage="$stage_root/${releaseDir}"
        mkdir -p "$stage/bin" "$stage/lib"

        install -m 0755 "target/${muslTarget}/release/sftcrd" "$stage/bin/sftcrd"
        install -m 0755 "target/${gnuTarget}/release/libsftcrd_ifd.so" "$stage/lib/libsftcrd_ifd.so"
        cp "${../LICENSE}" "$stage/LICENSE"
        cp "${../README.md}" "$stage/README.md"
        chmod 0644 "$stage/LICENSE" "$stage/README.md"

        patchelf --remove-rpath "$stage/lib/libsftcrd_ifd.so"

        runHook postBuild
      '';

      checkPhase = ''
        runHook preCheck

        stage="$TMPDIR/stage/${releaseDir}"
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

  # macOS portable build:
  # - Packages sftcrd binary and ifd-sftcrd.bundle with Info.plist metadata
  #   matching nix/darwin-module.nix
  # - Rewrites libsftcrd_ifd.dylib install_name to @rpath/libsftcrd_ifd.dylib
  #   and re-signs ad-hoc for Apple Silicon
  darwinDerivation =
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

        dylib="$bundle/Contents/MacOS/libsftcrd_ifd.dylib"
        install_name_tool -id @rpath/libsftcrd_ifd.dylib "$dylib"
        codesign -f -s - "$dylib"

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
  linuxDerivation
else if isDarwin then
  darwinDerivation
else
  throw "Unsupported platform for release-tarball: ${hostPlatform.system}"
