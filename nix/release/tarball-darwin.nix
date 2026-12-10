{
  lib,
  pkgs,
  version,
  releaseDir,
  tarballName,
  ifdSymbols,
  sftcrd,
  sftcrd-ifd,
}:
# macOS portable build:
# - Packages sftcrd binary and ifd-sftcrd.bundle with Info.plist metadata
#   matching nix/modules/darwin.nix
# - Rewrites libsftcrd_ifd.dylib install_name to @rpath/libsftcrd_ifd.dylib
#   and re-signs ad-hoc for Apple Silicon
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
    install -m 0644 "${../../LICENSE}" "$stage/LICENSE"
    install -m 0644 "${../../README.md}" "$stage/README.md"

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
}
