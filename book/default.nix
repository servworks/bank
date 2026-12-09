{ lib, stdenv, nix-gitignore, mdbook, mdbook-linkcheck, python3, callPackage, writeScript
, bank ? null
}:

let
  colorizedHelp = let
    help = callPackage ./colorized-help.nix {
      inherit bank;
    };
  in if bank != null then help else null;
in stdenv.mkDerivation {
  inherit colorizedHelp;

  name = "bank-book";

  src = nix-gitignore.gitignoreSource [] ./.;

  nativeBuildInputs = [ mdbook ];

  buildPhase = ''
    emitColorizedHelp() {
      command=$1

      if [[ -n "$colorizedHelp" ]]; then
          cat "$colorizedHelp/$command.md" >> src/reference/$command-cli.md
      else
          echo "Error: No bank executable passed to the builder" >> src/reference/$command-cli.md
      fi
    }

    emitColorizedHelp bank
    emitColorizedHelp bankd
    emitColorizedHelp bankadm

    mdbook build -d ./build
    cp -r ./build $out
  '';

  installPhase = "true";
}
