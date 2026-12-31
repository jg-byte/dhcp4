# SPDX-License-Identifier: GPL-3.0-only

MUSL_TARGET ?= $(shell uname -m)-unknown-linux-musl
NIGHTLY_CARGO ?= cargo +nightly
AST_GREP = pnpm --package=@ast-grep/cli@0.51.4 dlx ast-grep
STYLE_CONFIG = scripts/style/sgconfig.yml
RUSTFMT_FLAGS = --config imports_granularity=Module,group_imports=StdExternalCrate,format_macro_matchers=true,hex_literal_case=Lower

.PHONY: build build-static test test-veth test-musl fmt check-fmt style style-review test-style check lint doc check-configs check-examples kani fuzz miri asan clean

build:
	cargo build --locked

build-static:
	cargo build --release --locked --target $(MUSL_TARGET)

test:
	@$(CARGO_TEST_REPORT) cargo test --locked

# Runs the network tests, or those matching TEST, with rootless Podman.
test-veth: export TEST_REPORT_TITLE = Network tests
test-veth: export TEST_REPORT_RERUN = make test-veth TEST={test}
test-veth:
	DHCP4_REQUIRE_PRIVILEGED_TESTS=1 \
	CARGO_TARGET_$(shell rustc -vV | awk '/host:/ { print $$2 }' | tr a-z- A-Z_)_RUNNER='podman unshare unshare --net --mount --pid --fork --mount-proc setpriv --no-new-privs' \
		$(CARGO_TEST_REPORT) cargo test --locked --test linux_veth $(TEST)

test-musl:
	cargo test --locked --target $(MUSL_TARGET)

check-fmt: RUSTFMT_FLAGS += --check
fmt check-fmt:
	cargo fmt --all -- $(RUSTFMT_FLAGS)
	cargo fmt --manifest-path fuzz/Cargo.toml -- $(RUSTFMT_FLAGS)

# Error-level rules fail the scan. Warnings and hints need human review.
style: STYLE_FILTER = --min-severity warning
style style-review:
	$(AST_GREP) scan --config $(STYLE_CONFIG) $(STYLE_FILTER) \
		--report-style short $(wildcard build.rs src tests benches examples fuzz/fuzz_targets)

test-style:
	$(AST_GREP) test --config $(STYLE_CONFIG) --skip-snapshot-tests

check: lint doc test-style style-review

lint:
	cargo clippy --locked --all-targets --all-features -- -D warnings

doc:
	RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --lib

check-configs:
	@cargo build --locked --bins -q; failed=0; \
	for file in examples/client*.json examples/server*.json; do \
		case "$$file" in examples/client*) bin=dhcp4c ;; *) bin=dhcp4d ;; esac; \
		if cargo run --quiet --locked --bin "$$bin" -- --check-config "$$file"; \
		then echo "ok      $$file"; \
		else echo "FAILED  $$file"; failed=1; fi; \
	done; exit $$failed

check-examples: check-configs
	@cargo test --locked --test lifecycle example_lease -- --exact

kani:
	./scripts/kani.sh

fuzz:
	./scripts/fuzz.sh build

miri:
	MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check -Zmiri-disable-isolation" \
		$(NIGHTLY_CARGO) miri test --locked --lib

asan:
	RUSTFLAGS="-Zsanitizer=address" cargo +nightly test --locked --lib --target "$$(rustc -vV | awk '/host:/ { print $$2 }')"

clean:
	rm -rf target fuzz/target
