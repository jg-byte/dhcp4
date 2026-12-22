#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only

# Compare both sides of renames. A file moved out of src/ still changes the crate.
set -euo pipefail
base=${1:?expected base revision or --all}

select_job() {
  local job=$1 status
  shift
  if [[ "$base" != --all ]]; then
    if git diff --no-renames --quiet "$base" HEAD -- "$@" ':!*.md'; then
      return
    else
      status=$?
      [[ $status == 1 ]] || exit "$status"
    fi
  fi
  echo "$job"
}

# Package metadata in Cargo.toml (description, links, keywords) changes no build.
metadata='^[+-](description|keywords|categories|homepage|repository|documentation|readme|authors)[[:space:]]*='
manifest=(Cargo.toml)
if [[ "$base" != --all ]]; then
  manifest_diff=$(git diff --no-renames -U0 "$base" HEAD -- Cargo.toml | grep -E '^[+-]' | grep -vE '^(\+\+\+|---) ' || true)
  if [[ -n "$manifest_diff" ]] && ! grep -qvE "$metadata" <<<"$manifest_diff"; then
    manifest=()
  fi
fi
rust=("${manifest[@]}" Cargo.lock build.rs .cargo/ rust-toolchain.toml src/ Makefile scripts/ci-scope.sh scripts/test-report.py .github/workflows/ci.yml .github/actions/cargo-cache/)
select_job rust "${rust[@]}" tests/ examples/ .github/actions/rootless/
select_job veth "${rust[@]}" tests/linux_veth.rs tests/common/ .github/actions/rootless/ \
  ':(exclude,glob)src/**/tests.rs' ':(exclude,glob)src/**/proofs.rs'
select_job tooling .github/workflows/ scripts/ .github/actions/ Makefile
