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
          nativeBuildInputs = [ pkgs.protobuf ];
          meta = {
            description = "A key custodian: keys in locked memory, signing for the callers the kernel names";
            homepage = "https://github.com/daveman1010221/custodian";
            license = pkgs.lib.licenses.asl20;
            platforms = pkgs.lib.platforms.linux;
          };
        };

        # The Go client (go/), its tests run against the custodian built above: a TLS 1.3 handshake whose only key is
        # the custodian's.
        goClient = pkgs.buildGoModule {
          pname = "custodian-go";
          inherit version;
          src = pkgs.lib.cleanSource ./go;
          vendorHash = "sha256-hGyKoYYPOO/U/lEs1bKAc51qHrj1AKC9fBAutyn6ga0=";
          preCheck = "export CUSTODIAN_BIN=${custodian}/bin/custodian";
          # Verbose, so the log shows the handshake ran rather than skipped.
          checkFlags = [ "-v" ];
        };

        # The Go messages committed (go/custodianpb) are what the schema makes now.
        schemaInSync = pkgs.runCommand "custodian-schema-in-sync"
          { nativeBuildInputs = [ pkgs.protobuf pkgs.protoc-gen-go ]; } ''
          cp -r ${./proto} proto
          mkdir go
          protoc --go_out=go --go_opt=module=github.com/daveman1010221/custodian/go proto/custodian.proto
          diff -u ${./go/custodianpb/custodian.pb.go} go/custodianpb/custodian.pb.go
          touch $out
        '';
      in
      {
        packages.default = custodian;
        packages.custodian = custodian;
        checks.default = custodian;
        checks.go = goClient;
        checks.schema = schemaInSync;
        devShells.default = pkgs.mkShell {
          inputsFrom = [ custodian ];
          packages = [ pkgs.protobuf pkgs.protoc-gen-go pkgs.go pkgs.clippy pkgs.rustfmt ];
        };
      });
}
