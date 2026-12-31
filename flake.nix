# SPDX-License-Identifier: GPL-3.0-only

{
  description = "DHCPv4 client (dhcp4c) and server (dhcp4d) for Linux";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    rust-overlay.url = "github:oxalica/rust-overlay";
    crane.url = "github:ipetkov/crane";

    flake-parts.inputs.nixpkgs-lib.follows = "nixpkgs";
    rust-overlay.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    inputs:
    inputs.flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      flake = {
        overlays.default =
          final: prev:
          let
            rust = prev.pkgsBuildHost.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;

            rustPlatform = prev.makeRustPlatform {
              rustc = rust;
              cargo = rust;
            };

            craneLib = (inputs.crane.mkLib final).overrideToolchain (
              p: p.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml
            );
            package = inputs.self.lib.packageFor final {
              inherit rustPlatform craneLib;
            };
          in
          {
            dhcp4-rust = rust;
            dhcp4-rustPlatform = rustPlatform;

            dhcp4 =
              if final.stdenv.hostPlatform.isStatic then
                final.callPackage ./nix/static.nix { inherit package craneLib; }
              else
                package;
          };

        lib.packageFor =
          pkgs:
          {
            rustPlatform ? pkgs.rustPlatform,
            craneLib ? null,
          }:
          let
            manifest = builtins.fromTOML (builtins.readFile ./Cargo.toml);
            requiredRust = manifest.package.rust-version;
            actualRust =
              if craneLib != null then
                craneLib.rustc.version or "unknown"
              else
                rustPlatform.rust.rustc.version or rustPlatform.rustc.version or pkgs.rustc.version or "unknown";
          in
          assert pkgs.lib.assertMsg (
            actualRust == "unknown" || pkgs.lib.versionAtLeast actualRust requiredRust
          ) "dhcp4 requires rustc >= ${requiredRust}, but selected rustPlatform provides rustc ${actualRust}";
          pkgs.callPackage ./nix/package.nix {
            inherit rustPlatform craneLib;
          };
      };

      perSystem =
        { system, ... }:
        let
          pkgs = import inputs.nixpkgs {
            inherit system;
            overlays = [
              inputs.rust-overlay.overlays.default
              inputs.self.overlays.default
            ];
          };

          package = pkgs.dhcp4;
          staticPackage = pkgs.pkgsStatic.dhcp4;
        in
        {
          packages.default = package;
          packages.dhcp4 = package;
          packages.static = staticPackage;

          # CI builds and tests the glibc build with Cargo; check only what releases ship.
          checks.static = staticPackage;

          devShells.miri = pkgs.mkShell {
            packages = [
              (pkgs.rust-bin.nightly."2026-12-11".minimal.override {
                extensions = [
                  "rust-src"
                  "miri"
                ];
              })
            ];
            # Nix provides the selected compiler directly, without rustup.
            NIGHTLY_CARGO = "cargo";
          };

          devShells.default = pkgs.mkShell {
            packages = with pkgs; [
              cargo-audit
              cargo-machete
              dhcp4-rust
              iproute2
              nixfmt
              podman
              shellcheck
              util-linux
            ];
          };
        };
    };
}
