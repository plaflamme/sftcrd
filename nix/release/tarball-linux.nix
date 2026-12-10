{
  pkgs,
  version,
  releaseDir,
  tarballName,
  linuxBinaries,
}:
pkgs.stdenv.mkDerivation {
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
    install -m 0644 "${../../LICENSE}" "$stage/LICENSE"
    install -m 0644 "${../../README.md}" "$stage/README.md"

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
