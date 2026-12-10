{
  lib,
  pkgs,
  craneLib,
  src,
  rustToolchain,
  version,
  ifdSymbols,
}:
# Portable Linux binaries:
# - sftcrd daemon: statically linked with musl via cargo-zigbuild
# - libsftcrd_ifd.so: dynamically linked against glibc 2.31 via cargo-zigbuild
#   with Nix RPATH/RUNPATH stripped via patchelf
let
  arch = pkgs.stdenv.hostPlatform.parsed.cpu.name;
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
}
