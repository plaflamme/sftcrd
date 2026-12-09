{
  pkgs,
  optionsDoc,
  sftcrd,
  rustdoc,
  ...
}:
let
  ndgToml = pkgs.writeText "ndg.toml" ''
    title = "sftcrd Documentation"
    revision = "main"
    footer_text = "<a href=\"https://github.com/plaflamme/sftcrd\">sftcrd</a>"
  '';
in
pkgs.stdenv.mkDerivation {
  name = "sftcrd-docs";
  src = pkgs.lib.fileset.toSource {
    root = ../.;
    fileset = pkgs.lib.fileset.unions [
      ../docs
      ../README.md
    ];
  };

  nativeBuildInputs = [ pkgs.ndg ];

  buildPhase = ''

    mkdir -p input
    cp -rL ./docs/* input

    ${sftcrd}/bin/sftcrd config-reference > input/config-reference.md

    # Run NDG directly on the generated options.json
    # This will output a structured, complete HTML document set
    ndg --config-file ${ndgToml} \
      html \
      --module-options ${optionsDoc.optionsJSON}/share/doc/nixos/options.json \
      --options-filter-prefix services.sftcrd \
      --input-dir ./input \
      --output-dir ./dist
  '';

  installPhase = ''
    mkdir -p $out
    cp -r dist/* $out/
    cp -r ${rustdoc}/share/doc $out/rustdoc
  '';
}
