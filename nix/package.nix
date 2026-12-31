# SPDX-License-Identifier: GPL-3.0-only

{
  lib,
  rustPlatform,
  stdenv,
  craneLib ? null,
}:

let
  # Both vendoring backends use the same source hash, keyed differently.
  lock = builtins.fromTOML (builtins.readFile ../Cargo.lock);
  flowlimit = lib.findFirst (pkg: pkg.name == "flowlimit") (throw "missing flowlimit") lock.package;
  flowlimitHash = "sha256-8cywdsNrophoIvo137lgCIQs5i/XPgRjSnuOkd+JJjc=";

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

  # The test suites that need no privileges, run on the build that ships.
  testFlags = [
    "--lib"
    "--test"
    "config"
    "--test"
    "client_policy"
    "--test"
    "server_relay"
    "--test"
    "server_engine"
    "--test"
    "wire_and_lease"
    "--test"
    "lifecycle"
  ];

  # rustc drops relocation-model=pie without a warning where it is unsupported.
  hardeningCheck.postFixup = ''
    for bin in "$out"/bin/*; do
      $READELF -hW "$bin" | grep -E 'Type: +DYN' > /dev/null ||
        { echo "$bin is not position-independent"; exit 1; }
      $READELF -lW "$bin" | grep GNU_RELRO > /dev/null && $READELF -dW "$bin" | grep -w NOW > /dev/null ||
        { echo "$bin lacks full RELRO"; exit 1; }
      $READELF -lW "$bin" | grep -E 'GNU_STACK.* RW ' > /dev/null ||
        { echo "$bin has an executable stack"; exit 1; }
    done
  '';
in
if craneLib == null then
  rustPlatform.buildRustPackage (
    common
    // hardeningCheck
    // {
      cargoLock = {
        lockFile = ../Cargo.lock;
        outputHashes."flowlimit-${flowlimit.version}" = flowlimitHash;
      };
      cargoTestFlags = testFlags;
    }
  )
else
  let
    vendored = common // {
      cargoVendorDir = craneLib.vendorCargoDeps {
        inherit (common) src;
        cargoLockParsed = lock;
        outputHashes.${flowlimit.source} = flowlimitHash;
      };
    };
  in
  craneLib.buildPackage (
    vendored
    // hardeningCheck
    // {
      cargoArtifacts = craneLib.buildDepsOnly (
        vendored
        // {
          # Skip the default `cargo check`: the package build does not use its output.
          buildPhaseCargoCommand = "cargoWithProfile build --locked";
        }
      );
      cargoTestExtraArgs = lib.escapeShellArgs testFlags;
    }
  )
