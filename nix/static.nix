# SPDX-License-Identifier: GPL-3.0-only

{
  buildPackages,
  craneLib,
  package,
  stdenv,
}:

# Keep notice inputs out of the compilation cache. Reuse the binary build's
# vendored sources and toolchain without compiling any crates in this step.
craneLib.mkCargoDerivation {
  inherit (package)
    pname
    version
    meta
    passthru
    src
    cargoVendorDir
    ;
  pnameSuffix = "-release";
  cargoArtifacts = null;
  doInstallCargoArtifacts = false;
  nativeBuildInputs = [
    buildPackages.cargo-about
    buildPackages.python3
  ];

  buildPhaseCargoCommand = ''
    cp ${../about.toml} about.toml
    cp ${../scripts/notices.py} notices.py
    cp ${../scripts/test-notices.py} test-notices.py
    export MUSL_COPYRIGHT="$TMPDIR/musl.COPYRIGHT"
    tar -xOf ${stdenv.cc.libc.src} musl-${stdenv.cc.libc.version}/COPYRIGHT > "$MUSL_COPYRIGHT"
    python3 notices.py --target ${stdenv.hostPlatform.rust.rustcTarget} \
      --musl "$MUSL_COPYRIGHT" THIRD_PARTY_NOTICES.tar.gz
    python3 test-notices.py
  '';

  # The binaries have already been stripped and checked for hardening.
  dontFixup = true;
  installPhaseCommand = ''
    mkdir -p "$out/share/doc/dhcp4"
    cp -r ${package}/bin "$out/"
    cp THIRD_PARTY_NOTICES.tar.gz "$out/share/doc/dhcp4/"
  '';
}
