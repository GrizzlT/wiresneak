{
  description = "Wireguard alternative using Iroh";

  outputs = { self, nixpkgs, systems, ... }@inputs: let
    pkgs' = system: import nixpkgs {
      inherit system;
      overlays = [ inputs.rust-overlay.overlays.default ];
    };
    forSystems = f: nixpkgs.lib.genAttrs (nixpkgs.lib.remove "x86_64-darwin" (import systems)) (system: let
      pkgs = pkgs' system;

      mkDevShell = args: pkgs.mkShell (let
        options = let
          first = args options;
        in {
          shellHook = ''
            export RUST_SRC_PATH=${pkgs.rustPlatform.rustLibSrc}
            export NIX_CFLAGS_LINK="$NIX_CFLAGS_LINK -fuse-ld=mold"
          '';
          buildInputs = [ pkgs.nodejs ];
          nativeBuildInputs = first.nativeBuildInputs ++ [
            pkgs.mold
            pkgs.rust-analyzer
            pkgs.cargo-edit
            pkgs.cargo-deb
          ];
        } // (builtins.removeAttrs first [ "nativeBuildInputs" ]);
      in options);

      args = { inherit pkgs mkDevShell; };
    in f args);

    eachLinux = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ];
  in {
    packages = eachLinux (system: rec {
      wiresneak = nixpkgs.legacyPackages.${system}.callPackage ./nix/package.nix { };
      default = wiresneak;
    });
    nixosModules.irohMesh = import ./nix/module.nix;
    nixosModules.default = self.nixosModules.irohMesh;
    checks = eachLinux (system: {
      inherit (self.packages.${system}) wiresneak;
      mesh = import ./nix/check.nix { inherit nixpkgs system; };
    });

    devShells = forSystems ({ pkgs, mkDevShell, ... }: let
      mkShell = toolchain: mkDevShell (self: {
        nativeBuildInputs = [
          (toolchain.override {
            targets =  [ "x86_64-unknown-linux-musl" ];
          })
          pkgs.libressl
          pkgs.pkg-config
        ];
      });
    in rec {
      default = stable;

      stable = mkShell pkgs.rust-bin.stable.latest.default;
      nightly = mkShell (pkgs.rust-bin.selectLatestNightlyWith (toolchain: toolchain.default));
    });
  };

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    systems.url = "github:nix-systems/default";
    rust-overlay.url = "github:oxalica/rust-overlay";
  };
}

