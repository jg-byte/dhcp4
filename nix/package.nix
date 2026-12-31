# SPDX-License-Identifier: GPL-3.0-only

{
  lib,
  buildPackages,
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
        ../about.toml
        ../scripts/notices.py
        ../scripts/test-notices.py
        ../crates/cellrate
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

  # The compiler and vendored Cargo sources are still available here.
  # Extract musl's notices from the same source archive as the static libc.
  notices = lib.optionalAttrs stdenv.hostPlatform.isStatic {
    nativeBuildInputs = [
      buildPackages.cargo-about
      buildPackages.python3
    ];
    postInstall = ''
      export MUSL_COPYRIGHT="$TMPDIR/musl.COPYRIGHT"
      tar -xOf ${stdenv.cc.libc.src} musl-${stdenv.cc.libc.version}/COPYRIGHT > "$MUSL_COPYRIGHT"
      mkdir -p "$out/share/doc/dhcp4"
      python3 scripts/notices.py \
        --target ${stdenv.hostPlatform.rust.rustcTarget} --musl "$MUSL_COPYRIGHT" \
        "$out/share/doc/dhcp4/THIRD_PARTY_NOTICES.tar.gz"
      python3 scripts/test-notices.py
    '';
  };
in
if craneLib == null then
  rustPlatform.buildRustPackage (
    common
    // hardeningCheck
    // notices
    // {
      cargoLock.lockFile = ../Cargo.lock;
      cargoTestFlags = testFlags;
    }
  )
else
  # Dependencies build in their own derivation, which changes only with Cargo.lock.
  craneLib.buildPackage (
    common
    // hardeningCheck
    // notices
    // {
      cargoArtifacts = craneLib.buildDepsOnly (
        common
        // {
          # Skip the default `cargo check`: the package build does not use its output.
          buildPhaseCargoCommand = "cargoWithProfile build --locked";
        }
      );
      cargoTestExtraArgs = lib.escapeShellArgs testFlags;
    }
  )
