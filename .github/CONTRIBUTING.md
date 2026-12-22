# Contributing to dhcp4

Thank you for your interest in contributing to `dhcp4`.

## Contributor License Agreement

All contributions require signing the [Contributor License Agreement](../docs/CLA.md)
before they can be merged. This keeps the project available under
[GPL-3.0-only](../LICENSE) as well as commercial licensing.

## Local Checks

Run the following from the repository root before opening a pull request:

```sh
cargo fmt --all -- --check
make check
make test
make check-examples
```

When modifying wire parsing, state transitions, timers, or pool logic, also run:

```sh
make kani
make fuzz
```

`make fuzz` compiles the [fuzz targets](../fuzz/README.md). For [Miri](../docs/RFC-CONFORMANCE.md),
use `nix develop .#miri --command make miri` on Linux. Keep the native run
for kernel operations and exhaustive tests.

The [Linux network tests](workflows/ci.yml) run the real client, server
and helpers on virtual Ethernet links. On x86-64 Linux with rootless Podman,
`iproute2` and `util-linux`, run them from a directory the mapped users can
traverse. The runner needs subordinate user and group IDs for the helpers.

```sh
DHCP4_REQUIRE_PRIVILEGED_TESTS=1 \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER='podman unshare unshare --net --mount --pid --fork --mount-proc setpriv --no-new-privs' \
cargo test --locked --test linux_veth
```

UID 0 in the test namespace maps to your ordinary host account. The
`DHCP4_REQUIRE_PRIVILEGED_TESTS` flag makes missing prerequisites fail
the test instead of silently skipping it.

## Code Conventions

- **`unsafe` isolation**: `unsafe_code = "deny"` is enforced crate-wide except
  in `src/sys.rs`. Keep all new code outside `src/sys.rs` free of `unsafe`, and
  document safety invariants for any change to `src/sys.rs`.
- **SPDX headers**: Include an `SPDX-License-Identifier: GPL-3.0-only` header
  on new Rust, Nix, and shell files.
- **Verification**: Bug fixes should include a regression test. Prefer unit
  tests, exhaustive where the inputs fall into a few classes. Add a fuzz seed
  for a packet parsing bug, and a Kani harness only for a property no test can
  cover.

## Continuous integration

Pull requests and pushes to `main` run one [CI check](workflows/ci.yml).
Rust changes run formatting, Clippy, tests and example validation.
Changes to the daemons or network fixtures also run the virtual Ethernet
tests using the same Cargo build. Documentation-only PRs keep the required
status without compiling. Preview a branch with `bash scripts/ci-scope.sh origin/main`.

[Full checks](workflows/full.yml) run every Monday, on manual CI runs and
before releases. They add Nix, Kani and fuzz target compilation. Container jobs require
rootless Podman. Only `main` caches the Nix store and verifier image.

[Dependency checks](workflows/deny.yml) run daily and on dependency changes.
In public repositories, [CodeQL](workflows/codeql.yml) scans Rust and GitHub
Actions weekly and on relevant changes.

## Releases

Run `nix build .#static` to build static musl binaries in `result/bin/`.
For releases with binaries, verify each download before installing it.
For example, to verify `dhcp4d` on x86-64, run

```sh
gh attestation verify dhcp4d-x86_64-linux --repo jg-byte/dhcp4
```

To cut a release, increase the package version in `Cargo.toml` using
`MAJOR.MINOR.PATCH`, update `Cargo.lock` with `cargo check`, and include both
files in a pull request. Refresh the separate fuzz lockfile with
`cargo check --manifest-path fuzz/Cargo.toml --bins` and include
`fuzz/Cargo.lock` too. Leave the version unchanged for ordinary changes.

After the merge, a maintainer runs the GitHub Release workflow on `main` from
the Actions menu or with `gh workflow run release.yml --ref main`. The workflow
runs the full CI suite on that commit before tagging it as `vX.Y.Z`. It can
reuse a matching tag and never moves an existing tag.

Public releases require the static Linux binaries and provenance bundles for
both x86-64 and ARM64. Private releases include source and generated notes only.
