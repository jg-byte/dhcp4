#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only

# Compare the PR merge commit with its first parent. Include both paths of
# renames and fail the job if Git cannot read either tree.
set -euo pipefail
base=$1
head=$2

check() {
    local name=$1 status=0
    shift
    git --glob-pathspecs diff --quiet --no-renames "$base" "$head" -- "$@" || status=$?
    case $status in
        0) ;;
        1) echo "$name=true" ;;
        *) exit "$status" ;;
    esac
}

check codeql '**/*.rs' '**/Cargo.toml' '**/Cargo.lock' '.github/workflows/**' '.github/actions/**'
check deny Cargo.toml 'crates/*/Cargo.toml' Cargo.lock deny.toml .github/workflows/deny.yml
check nix flake.nix flake.lock 'nix/**' rust-toolchain.toml Cargo.toml 'crates/*/Cargo.toml' Cargo.lock \
    scripts/ci-nix.sh scripts/notices.py scripts/test-notices.py about.toml LICENSE \
    .github/workflows/nix.yml .github/workflows/release.yml \
    '.github/actions/rootless/**' '.github/actions/static/**'
check kani scripts/Containerfile.kani 'scripts/kani*' 'crates/*/src/proofs.rs' .github/workflows/full.yml
check fuzz scripts/Containerfile.fuzz scripts/fuzz.sh .github/workflows/full.yml
