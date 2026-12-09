{
  description = "bank: a multi-tenant Nix binary cache server and CLI";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    crane.url = "github:ipetkov/crane";
  };

  outputs = { self, nixpkgs, crane }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      buildFor = pkgs: import ./nix/crane.nix { inherit pkgs; craneLib = crane.mkLib pkgs; root = ./.; };
    in {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          native = buildFor pkgs;
        in {
          default = native.package;
          bank = native.package;
        });

      checks = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          build = buildFor pkgs;
        in {
          inherit (build) clippy fmt;
        });

      nixosModules.bankd = import ./nix/bankd.nix self;
      nixosModules.default = self.nixosModules.bankd;

      devShells = forAllSystems (system:
        let pkgs = import nixpkgs { inherit system; };
        in {
          default = pkgs.mkShell {
            BANK_DISTRIBUTOR = "bank";
            NIX_PATH = "nixpkgs=${pkgs.path}";
            packages = with pkgs; [
              cargo rustc rustfmt clippy rust-analyzer pkg-config
              nix boost libarchive sqlite postgresql jq
            ];
          };
        });
    };
}
