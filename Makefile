# SPDX-License-Identifier: GPL-3.0-only

MUSL_TARGET ?= $(shell uname -m)-unknown-linux-musl
NIGHTLY_CARGO ?= cargo +nightly

.PHONY: build build-static test test-veth test-musl check lint doc check-configs check-examples kani fuzz miri asan clean

build:
	cargo build --locked

build-static:
	cargo build --release --locked --target $(MUSL_TARGET)

test:
	python3 scripts/test-report.py -- cargo test --locked

# Runs the network tests, or those matching TEST, with rootless Podman.
test-veth:
	DHCP4_REQUIRE_PRIVILEGED_TESTS=1 \
	CARGO_TARGET_$(shell rustc -vV | awk '/host:/ { print $$2 }' | tr a-z- A-Z_)_RUNNER='podman unshare unshare --net --mount --pid --fork --mount-proc setpriv --no-new-privs' \
		python3 scripts/test-report.py --title "Network tests" \
		--rerun "make test-veth TEST={test}" -- \
		cargo test --locked --test linux_veth $(TEST)

test-musl:
	cargo test --locked --target $(MUSL_TARGET)

check: lint doc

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
