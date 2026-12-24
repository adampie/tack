{
  description = "Show what a Nix flake change does to the live system";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      cargo = lib.importTOML ./Cargo.toml;
      day = lib.substring 0 8 self.lastModifiedDate;
      date = lib.concatStringsSep "-" [
        (lib.substring 0 4 day)
        (lib.substring 4 2 day)
        (lib.substring 6 2 day)
      ];
    in
    {
      packages = lib.genAttrs systems (system: {
        default = nixpkgs.legacyPackages.${system}.rustPlatform.buildRustPackage {
          pname = "tack";
          # There are no releases, so the commit's date is what tells two builds apart in a plan.
          version = "${cargo.package.version}-unstable-${date}";

          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./Cargo.lock
              ./Cargo.toml
              ./src
            ];
          };
          cargoLock.lockFile = ./Cargo.lock;

          # scripts/check.sh runs the tests. They call /bin/cat, which a Nix build cannot see.
          doCheck = false;

          # tack runs the machine's own nix, nix-store and sudo, so none of them are wrapped in here.
          meta = {
            inherit (cargo.package) description;
            homepage = cargo.package.repository;
            license = lib.licenses.mit;
            mainProgram = "tack";
            platforms = systems;
          };
        };
      });
    };
}
