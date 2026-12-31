# Contributing to dhcp4

[Open an issue](https://github.com/jg-byte/dhcp4/issues/new/choose) to report a bug
or suggest a feature. For network problems, include a minimal configuration
and use synthetic addresses and client IDs.
[Report vulnerabilities privately](SECURITY.md).

## Pull requests

Describe the change and how you tested it. For protocol changes, include
a regression test or a packet example when possible.

Every commit must be [cryptographically signed](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits).
Use `git commit -S` or enable signing by default with `git config commit.gpgsign true`.

### First contribution

You keep your copyright. The [contributor agreement](../docs/CLA.md) lets the
maintainer sublicense your work under open-source and proprietary terms.
GitHub Actions prompts you on your first pull request. If you agree,
post `/cla accept v1.0` as a new comment. Each co-author accepts from
their own account. You only need to do this once per version.

## Local Checks

Run the following from the repository root before opening a pull request:

```sh
make check-fmt
make check
make test
make check-examples
```

When modifying wire parsing, state transitions, timers, or pool logic, also run:

```sh
make kani
make fuzz
```

`make kani` requires Git, Python 3.11 or later and Podman. The first run
caches the [Kani runner](https://github.com/jg-byte/actions/tree/main/kani)
pinned in [full.yml](workflows/full.yml). Run one proof with
`./scripts/kani.sh --harness NAME`. Set `CONTAINER_ENGINE=docker` to use
Docker, `KANI_JOBS` to run more than one solver or `KANI_MEMORY_LIMIT` to
cap container memory.

`make fuzz` compiles the [fuzz targets](../fuzz/README.md). For [Miri](../docs/VERIFICATION.md#kani-and-miri),
use `nix develop .#miri --command make miri` on Linux. Keep the native run
for kernel operations and exhaustive tests.

The server uses the `no_std` core of [Flowlimit](https://github.com/jg-byte/flowlimit).
The first Cargo build fetches the Git revision pinned in `Cargo.toml`.
When updating it, refresh both Cargo lockfiles and `flowlimitHash` in
[`nix/package.nix`](../nix/package.nix). Review any license changes before
updating the checksum in [`about.toml`](../about.toml).

`make test` uses Cargo's native output. Run `cargo test NAME -- --show-output`
to see why a test skipped a privileged operation. CI reports skipped tests
separately and includes rerun commands for failures.

The [Linux network tests](workflows/ci.yml) run the real client, server
and helpers on virtual Ethernet links. On Linux with rootless Podman, `iproute2`
and `util-linux`, run them with `make test-veth` from a directory the mapped
users can traverse. The runner needs subordinate user and group IDs for the
helpers. UID 0 in the test namespace maps to your ordinary host account. Missing
prerequisites fail these tests instead of skipping them.

## Code Conventions

Follow [Google’s Rust Style Guide](https://google.github.io/styleguide/rustguide.html)
for API design and implementation. Use the Cargo layout. Define APIs in leaf
modules. Parent modules declare their children and can re-export public items.
The repository enforces this layout even for short entry points. A module
with only tests or proofs as children still counts as a leaf. Keep unit
tests in the corresponding `tests.rs`. Run `make fmt` for the crate and fuzz
targets.

`make check` and the CI lint job run the [ast-grep rules](../scripts/style/rules)
and their regression tests. Install pnpm to run the pinned CLI locally.
The scan covers the crate, tests, examples, benchmarks and fuzz targets.
Errors fail the check. GitHub annotates warnings and review notes separately.

| Command | What it checks |
| --- | --- |
| `make check-fmt` | Formatting, import grouping, hex literals and macro matchers |
| `make check` | Clippy, rustdoc, the full style scan and the rule tests |
| `make style` | Errors and warnings about imports, borrows, accessors, constructors and control flow |
| `make style-review` | The same scan plus notes about ownership, dispatch, modules, type inference and macros |
| `make test-style` | Examples that should match or be skipped by each ast-grep rule |

Use `try_new` or `try_new_<variant>` for fallible constructors. The scan checks
inherent `new` variants and functions that return `Result<Self, _>` by delegating
to a constructor. It also flags module imports of `BuildHasher` and `FromStr`
when their methods appear in one function. Check other traits during review.
[Clippy](../clippy.toml) resolves aliases and method calls for panic recovery
and access to poisoned locks.

Check the callers before changing an API. Syntax alone cannot infer ownership
requirements or examine expanded macros. Consider whether a
public enum can grow, whether a returned collection needs ownership and whether
a trait has a generic or dynamic caller. Prefer ordinary Rust to macros. Keep
`macro_rules!` for simple repetition such as the Serde implementations in
[`config.rs`](../src/config.rs), where each type's `FromStr` handles validation.
When adding a rule, include both matching and nonmatching examples in
[`scripts/style/tests`](../scripts/style/tests).

### Linux system calls

Prefer safe standard library or `rustix` APIs. The crate denies
`unsafe_code` by default. Under `src/`, keep necessary exceptions in private
[`sys` leaf modules](../src/sys/). Limit [`src/sys.rs`](../src/sys.rs)
to module declarations and safe re-exports.

Each file that needs `unsafe` must explain why in its own
`#![expect(unsafe_code, reason = "...")]`. Put `#[deny(unsafe_code)]` on child
test module declarations so tests need their own exception. Keep each block
to one unsafe operation and document its invariants in a preceding
`// SAFETY:` comment.

### Source files and tests

- **SPDX headers**: Include an `SPDX-License-Identifier: GPL-3.0-only` header
  on new Rust, Nix, and shell files.
- **Verification**: Bug fixes should include a regression test. Prefer unit
  tests, exhaustive where the inputs fall into a few classes. Add a fuzz seed
  for a packet parsing bug, and a Kani harness only for a property no test can
  cover.

## Continuous integration

Opening, reopening or pushing to a pull request starts one [CI run](workflows/ci.yml).
A new push, close or merge cancels outstanding checks for that PR. The same
applies to Dependabot PRs. Other PRs, pushes to `main` and releases run independently.

CI checks formatting, Clippy, documentation, tests, example configurations,
network behavior, scripts and workflows. These checks also run on pushes to
`main` that change more than documentation. The run summary lists failed and
skipped tests. Compiled dependencies are reused between runs.

[Path filters](../scripts/pr-checks.sh) select additional checks. Changes to
the flake, `nix/`, the Rust version, dependencies, license inputs or release
workflow require the [Nix build](workflows/nix.yml) to pass. It checks the license
bundles for both release targets.

[Full checks](workflows/full.yml) run every Monday, on manual runs and before
releases. They add Nix, Kani and fuzz target compilation.
Pull requests run Kani for changes to the launcher or a `proofs.rs` file under `src/`
and build fuzz targets for changes to the fuzz image or script. Changes to
the full workflow run both checks.
Container jobs require rootless Podman. Pull requests can restore the Nix
store and verifier image from `main`. Only `main` writes these caches.

[Dependency checks](workflows/deny.yml) run daily and on dependency changes.
In public repositories, [CodeQL](workflows/codeql.yml) scans Rust and GitHub
Actions weekly and on relevant changes.

## Releases

Run `nix build .#static` to build static musl binaries in `result/bin/`.
The same build generates and verifies
`result/share/doc/dhcp4/THIRD_PARTY_NOTICES/`. Its `index.txt` lists
the target's Cargo dependencies, including build dependencies and procedural
macros. The build also collects the bundled SQLite version, musl's copyright
notice from the pinned source archive and the compiler's standard library notices.

Crane packages the notices separately from compilation, so changes to
[about.toml](../about.toml) or the notice scripts reuse the binaries.
[cargo-about](https://github.com/EmbarkStudios/cargo-about) runs offline
against the same vendored sources. The build checks its coverage against
`cargo tree`. Review any new license terms before updating `about.toml`.

Run `nix build .#archive` to package the tested binaries and notices together.
The build extracts the archive and compares both directories with the
static package. Verify a published x86-64 archive before extracting it.

```sh
gh attestation verify dhcp4-x86_64-linux.tar.gz --repo jg-byte/dhcp4
```

To cut a release, increase the package version in `Cargo.toml` using
`MAJOR.MINOR.PATCH`, update `Cargo.lock` with `cargo check`, and include both
files in a pull request. Refresh the separate fuzz lockfile with
`cargo check --manifest-path fuzz/Cargo.toml --bins` and include
`fuzz/Cargo.lock` too. Leave the version unchanged for ordinary changes.

After the merge, a maintainer runs the Release workflow on `main` from
the Actions menu or with `gh workflow run release.yml --ref main`. The workflow
runs the full CI suite on that commit before tagging it as `vX.Y.Z`. It can
reuse a matching tag and never moves an existing tag.

Public releases require the verified archives and provenance bundles for both
x86-64 and ARM64. Private releases include source and generated
notes only.

## Maintainer review

The **Contributor agreement** check identifies the PR author, commit
authors and co-authors. It verifies unedited commands by account ID on
this PR and earlier PRs in this repository. The repository owner and
Dependabot on its own updates are exempt.

If the original comment is missing or edited, ask the author to post
the command again. To recheck a PR, run the **Contributor agreement**
workflow with its number.

Before merging, confirm that the author list is complete and review any
third-party licenses for both open-source and proprietary distribution.
Ask authors to submit patches from issues through a pull request. Update
the agreement version and acceptance command together when the terms change.
