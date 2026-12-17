{
  description = "custodian: a key custodian that holds keys in locked memory and signs for the callers the kernel names";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" ] (system:
      let
        pkgs = import nixpkgs { inherit system; };
        version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;

        custodian = pkgs.rustPlatform.buildRustPackage {
          pname = "custodian";
          inherit version;
          src = pkgs.lib.cleanSource ./.;
          cargoLock.lockFile = ./Cargo.lock;
          # The schema's Rust is generated at build time.
          nativeBuildInputs = [ pkgs.capnproto ];
          meta = {
            description = "A key custodian: keys in locked memory, signing for the callers the kernel names";
            homepage = "https://github.com/daveman1010221/custodian";
            license = pkgs.lib.licenses.asl20;
            platforms = pkgs.lib.platforms.linux;
          };
        };
      in
      {
        packages.default = custodian;
        packages.custodian = custodian;
        checks.default = custodian;
        devShells.default = pkgs.mkShell {
          inputsFrom = [ custodian ];
          packages = [ pkgs.capnproto pkgs.clippy pkgs.rustfmt ];
        };
      });
}
