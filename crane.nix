{ pkgs, craneLib, extra ? { } }:
let
  src = pkgs.lib.cleanSourceWith {
    src = ./.;
    filter = path: type:
      (craneLib.filterCargoSources path type)
      || pkgs.lib.hasSuffix ".toml" path
      || pkgs.lib.hasSuffix ".html" path
      || pkgs.lib.hasSuffix ".cpp" path
      || pkgs.lib.hasSuffix ".hpp" path
      || pkgs.lib.hasSuffix ".sh" path
      || pkgs.lib.hasPrefix (toString ./src/server/core/hash/tests + "/") path
      || pkgs.lib.hasPrefix (toString ./src/server/core/nix_store/tests + "/") path;
  };
  nativeBuildInputs = [
    pkgs.buildPackages.pkg-config
    pkgs.installShellFiles
  ];
  buildInputs = [
    pkgs.nix
    pkgs.boost
    pkgs.libarchive
  ];
  common = {
    inherit src nativeBuildInputs buildInputs;
    pname = "attic";
    version = "0.1.0";
    strictDeps = true;
    ATTIC_DISTRIBUTOR = "attic";
    installCargoArtifactsMode = "use-zstd";
  } // extra;
  cargoArtifacts = craneLib.buildDepsOnly common;
in {
  package = craneLib.buildPackage (common // {
    inherit cargoArtifacts;
    doCheck = false;
    postInstall = pkgs.lib.optionalString (pkgs.stdenv.hostPlatform == pkgs.stdenv.buildPlatform) ''
      installShellCompletion --cmd attic \
        --bash <($out/bin/attic gen-completions bash) \
        --zsh <($out/bin/attic gen-completions zsh) \
        --fish <($out/bin/attic gen-completions fish)
    '';
    meta.mainProgram = "attic";
  });
  clippy = craneLib.cargoClippy (common // {
    inherit cargoArtifacts;
    cargoClippyExtraArgs = "--all-targets -- -D warnings";
  });
  fmt = craneLib.cargoFmt { inherit src; };
}
