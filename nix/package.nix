# SPDX-License-Identifier: GPL-3.0-only

{
  lib,
  rustPlatform,
  stdenv,
  craneLib ? null,
}:

let
  common = {
    pname = "dhcp4";
    passthru.inventoryVersion = 1;
    version = (builtins.fromTOML (builtins.readFile ../Cargo.toml)).package.version;

    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../Cargo.toml
        ../Cargo.lock
        ../src
        ../tests
        # Tests check the example files, including the copies in the README.
        ../examples
        ../LICENSE
      ];
    };

    # Socket activation needs the same classic BPF programs that dhcp4c verifies.
    passthru.clientFilters = lib.importJSON ../src/raw/filters.json;

    doCheck = stdenv.buildPlatform.canExecute stdenv.hostPlatform;

    hardeningEnable = [
      "relro"
      "bindnow"
    ];

    env.RUSTFLAGS = toString [
      "-C relocation-model=pie"
      "-C link-arg=-Wl,-z,relro,-z,now,-z,noexecstack"
    ];

    meta = {
      description = "DHCPv4 client (dhcp4c) and server (dhcp4d) for Linux";
      homepage = "https://github.com/jg-byte/dhcp4";
      license = lib.licenses.gpl3Only;
      platforms = lib.platforms.linux;
    };
  };

  # Native builds exercise the non-privileged test suites.
  # Cross builds keep the existing library-only check where executable.
  testFlags = [
    "--lib"
  ]
  ++ lib.optionals (stdenv.buildPlatform == stdenv.hostPlatform) [
    "--test"
    "config"
    "--test"
    "client_policy"
    "--test"
    "server_relay"
    "--test"
    "wire_and_lease"
    "--test"
    "lifecycle"
  ];
in
if craneLib == null then
  rustPlatform.buildRustPackage (
    common
    // {
      cargoLock.lockFile = ../Cargo.lock;
      cargoTestFlags = testFlags;
    }
  )
else
  # Dependencies build in their own derivation, which changes only with Cargo.lock.
  craneLib.buildPackage (
    common
    // {
      cargoArtifacts = craneLib.buildDepsOnly common;
      cargoTestExtraArgs = lib.escapeShellArgs testFlags;
    }
  )
