#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only

set -euo pipefail
script="$(dirname "$0")/pr-checks.sh"
repo=$(mktemp -d)
trap 'rm -rf "$repo"' EXIT
git init -q "$repo"
empty=$(git -C "$repo" write-tree)

expect_checks() {
    local expected=$1 path tree pair base head actual
    shift
    git -C "$repo" read-tree --empty
    for path in "$@"; do
        mkdir -p "$repo/$(dirname "$path")"
        touch "$repo/$path"
        git -C "$repo" add -- "$path"
    done
    tree=$(git -C "$repo" write-tree)
    # A removal must trigger the same checks as an addition.
    for pair in "$empty $tree" "$tree $empty"; do
        read -r base head <<< "$pair"
        actual=$(GIT_DIR="$repo/.git" bash "$script" "$base" "$head")
        if [[ ${actual//$'\n'/ } != "$expected" ]]; then
            echo "Expected '$expected' for $*, got '$actual'" >&2
            exit 1
        fi
    done
}

expect_checks '' docs/CONFIGURATION.md
expect_checks 'codeql=true' src/server.rs
expect_checks 'codeql=true' fuzz/Cargo.lock
expect_checks 'codeql=true' .github/workflows/ci.yml
expect_checks 'codeql=true' .github/actions/cargo-cache/action.yml
expect_checks 'codeql=true nix=true' .github/actions/rootless/action.yml
expect_checks 'codeql=true nix=true' .github/actions/static/action.yml
expect_checks 'nix=true' rust-toolchain.toml
expect_checks 'nix=true' scripts/notices.py
expect_checks 'nix=true' scripts/test-notices.py
expect_checks 'nix=true' about.toml
expect_checks 'nix=true' LICENSE
expect_checks 'codeql=true nix=true' .github/workflows/release.yml
expect_checks 'codeql=true deny=true nix=true' Cargo.lock
expect_checks 'codeql=true deny=true nix=true' crates/cellrate/Cargo.toml
expect_checks 'codeql=true kani=true' crates/cellrate/src/proofs.rs
expect_checks 'deny=true' deny.toml
expect_checks 'kani=true' scripts/Containerfile.kani
expect_checks 'fuzz=true' scripts/Containerfile.fuzz
expect_checks 'codeql=true kani=true fuzz=true' .github/workflows/full.yml
# A grouped Dependabot update may affect several independent checks.
expect_checks 'codeql=true deny=true nix=true kani=true' \
    Cargo.lock flake.lock fuzz/Cargo.lock scripts/Containerfile.kani
