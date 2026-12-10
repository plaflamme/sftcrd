{
  lib,
  pkgs,
  self,
  nix-wrapper-modules,
  nixosModule,
  darwinModule,
  sftcrd,
  rustdoc,
  ...
}:
let
  linuxPkgs = pkgs // {
    stdenv = pkgs.stdenv // {
      hostPlatform = pkgs.stdenv.hostPlatform // {
        isLinux = true;
        isDarwin = false;
      };
    };
  };

  darwinPkgs = pkgs // {
    stdenv = pkgs.stdenv // {
      hostPlatform = pkgs.stdenv.hostPlatform // {
        isLinux = false;
        isDarwin = true;
      };
    };
  };

  mkOptionsMd =
    {
      name,
      title,
      module,
      modulePkgs,
    }:
    let
      eval = lib.evalModules {
        specialArgs = { pkgs = modulePkgs; };
        modules = [
          module
          { _module.check = false; }
        ];
      };

      optionsDoc = pkgs.nixosOptionsDoc {
        options = eval.options;
        transformOptions =
          opt:
          if lib.hasPrefix "services.sftcrd" opt.name then
            opt
            // {
              declarations = map (
                decl:
                let
                  declStr = toString decl;
                  prefix = "${toString self}/";
                in
                if lib.hasPrefix prefix declStr then
                  let
                    rel = lib.removePrefix prefix declStr;
                  in
                  {
                    url = "https://github.com/plaflamme/sftcrd/blob/main/${rel}";
                    name = rel;
                  }
                else
                  decl
              ) opt.declarations;
            }
          else
            opt // { visible = false; };
      };
    in
    pkgs.runCommand "sftcrd-${name}-options.md" { } ''
      {
        echo "# ${title}"
        echo ""
        cat ${optionsDoc.optionsCommonMark}
      } > "$out"
    '';

  nixosOptionsMd = mkOptionsMd {
    name = "nixos";
    title = "NixOS Module Options";
    module = nixosModule;
    modulePkgs = linuxPkgs;
  };

  darwinOptionsMd = mkOptionsMd {
    name = "darwin";
    title = "nix-darwin Module Options";
    module = darwinModule;
    modulePkgs = darwinPkgs;
  };

  configReferenceMd = pkgs.runCommand "sftcrd-config-reference.md" { } ''
    ${sftcrd}/bin/sftcrd config-reference > "$out"
  '';

  mdbook = nix-wrapper-modules.wrappers.mdbook.wrap {
    inherit pkgs;
    mainBook = "sftcrd";
    books.sftcrd = {
      book = {
        book = {
          title = "sftcrd Documentation";
          language = "en";
        };
        output.html.git-repository-url = "https://github.com/plaflamme/sftcrd";
      };
      summary = [
        {
          data = "prefix";
          name = "Overview";
          path = "index.md";
          src = ../README.md;
        }
        {
          data = "title";
          name = "Guides";
        }
        {
          data = "numbered";
          name = "Installation & Setup";
          path = "installation/index.md";
          src = ../docs/installation/index.md;
          subchapters = [
            {
              data = "numbered";
              name = "Debian / Ubuntu";
              path = "installation/debian.md";
              src = ../docs/installation/debian.md;
            }
            {
              data = "numbered";
              name = "NixOS";
              path = "installation/nixos.md";
              src = ../docs/installation/nixos.md;
            }
            {
              data = "numbered";
              name = "nix-darwin (macOS)";
              path = "installation/darwin.md";
              src = ../docs/installation/darwin.md;
            }
            {
              data = "numbered";
              name = "Standalone CLI";
              path = "installation/standalone.md";
              src = ../docs/installation/standalone.md;
            }
          ];
        }
        {
          data = "numbered";
          name = "Applets & Defaults";
          path = "applets.md";
          src = ../docs/applets.md;
        }
        {
          data = "title";
          name = "Reference";
        }
        {
          data = "numbered";
          name = "CLI Reference";
          path = "cli.md";
          src = ../docs/cli.md;
        }
        {
          data = "numbered";
          name = "Configuration Reference";
          path = "config.md";
          src = ../docs/config.md;
          build = ''
            mkdir -p "$book_src/generated"
            ln -s ${configReferenceMd} "$book_src/generated/config-reference.md"
          '';
        }
        {
          data = "numbered";
          name = "NixOS Module Options";
          path = "options-nixos.md";
          src = nixosOptionsMd;
        }
        {
          data = "numbered";
          name = "nix-darwin Module Options";
          path = "options-darwin.md";
          src = darwinOptionsMd;
        }
        {
          data = "numbered";
          name = "Development & Releasing";
          path = "development.md";
          src = ../docs/development.md;
        }
      ];
    };
  };
in
pkgs.runCommand "sftcrd-docs" { } ''
  ${lib.getExe mdbook} "$out"
  cp -r ${rustdoc}/share/doc "$out/rustdoc"
''
