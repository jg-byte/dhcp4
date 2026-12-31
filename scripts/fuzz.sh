#!/usr/bin/env bash

# SPDX-License-Identifier: GPL-3.0-only

# Build (and optionally run) dhcp4's libFuzzer targets in a pinned
# Linux container.
#
# Usage:
#   scripts/fuzz.sh build                 # compile-check all targets (default)
#   scripts/fuzz.sh run <target> [args]   # fuzz one target (e.g. decode)
#
# Set CONTAINER_ENGINE=docker for Docker. The fuzz crate lives at fuzz/ and is
# detached from the main crate; cargo-fuzz is invoked from the repository root.
# Cache registry and Git sources for the offline build.
set -euo pipefail

action=${1:-build}
if [ "$#" -gt 0 ]; then shift; fi

here=$(cd "$(dirname "$0")" && pwd)
crate_root=$(cd "$here/.." && pwd)
engine=${CONTAINER_ENGINE:-podman}
cf_version=$(sed -n 's/^ARG CARGO_FUZZ_VERSION=//p' "$here/Containerfile.fuzz")
nightly=$(sed -n 's/^ARG RUST_NIGHTLY=//p' "$here/Containerfile.fuzz")
if [[ -z "$cf_version" || -z "$nightly" ]]; then
  echo "FAILED: missing build args in Containerfile.fuzz" >&2
  exit 1
fi
image="localhost/dhcp4-fuzz:${cf_version}-${nightly}"
registry=${FUZZ_REGISTRY:-dhcp4-cargo-registry}

if ! "$engine" image inspect "$image" >/dev/null 2>&1; then
  echo "==> Building $image (one-time: pinned nightly toolchain + cargo-fuzz)"
  "$engine" build -t "$image" -f "$here/Containerfile.fuzz" "$here"
fi

# Only dependency fetching has network access. Both phases see read-only
# source. A fuzzing session can update its corpus and save crash artifacts.
run() {
  "$engine" run --rm --cap-drop=all --security-opt=no-new-privileges --security-opt label=disable \
    -v "$registry:/usr/local/cargo/registry" -v dhcp4-fuzz-git:/usr/local/cargo/git \
    -v "$crate_root:/src:ro" \
    -w /src -e CARGO_TARGET_DIR=/tmp/target -e RUSTUP_TOOLCHAIN="$nightly" \
    "$@"
}

echo "==> Fetching locked fuzz dependencies"
run "$image" cargo fetch --locked --manifest-path fuzz/Cargo.toml

case "$action" in
  build)
    echo "==> Compile-checking fuzz targets"
    run --network=none -e CARGO_NET_OFFLINE=true "$image" cargo fuzz build --target-dir /tmp/target
    ;;
  run)
    [ "$#" -ge 1 ] || { echo "usage: $0 run <target> [libfuzzer args]" >&2; exit 2; }
    target=$1
    shift
    mkdir -p "$crate_root/fuzz/corpus" "$crate_root/fuzz/artifacts"
    if [ "$target" = wan_receive ]; then
      mkdir -p "$crate_root/fuzz/corpus/wan_receive"
      set -- fuzz/corpus/wan_receive fuzz/seeds/wan_receive -- "$@"
    else
      set -- -- "$@"
    fi
    run --network=none -e CARGO_NET_OFFLINE=true \
      -v "$crate_root/fuzz/corpus:/src/fuzz/corpus" \
      -v "$crate_root/fuzz/artifacts:/src/fuzz/artifacts" \
      "$image" cargo fuzz run --target-dir /tmp/target "$target" "$@"
    ;;
  *)
    echo "unknown action: $action (expected build|run)" >&2
    exit 2
    ;;
esac
