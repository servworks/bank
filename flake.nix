{
  description = "attic: a multi-tenant Nix binary cache server and CLI";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    crane.url = "github:ipetkov/crane";
  };

  outputs = { self, nixpkgs, crane }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" "x86_64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      buildFor = pkgs: import ./crane.nix { inherit pkgs; craneLib = crane.mkLib pkgs; };
    in {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          native = buildFor pkgs;
        in {
          default = native.package;
          attic = native.package;
        });

      checks = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          build = buildFor pkgs;
        in {
          inherit (build) clippy fmt;
        });

      nixosModules.atticd = import ./nixos/atticd.nix self;
      nixosModules.default = self.nixosModules.atticd;

      devShells = forAllSystems (system:
        let pkgs = import nixpkgs { inherit system; };
        in {
          default = pkgs.mkShell {
            ATTIC_DISTRIBUTOR = "attic";
            NIX_PATH = "nixpkgs=${pkgs.path}";
            packages = with pkgs; [
              cargo rustc rustfmt clippy rust-analyzer pkg-config
              nix boost libarchive sqlite postgresql jq
            ];
          };
        });
    };
}
