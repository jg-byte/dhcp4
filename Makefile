# SPDX-License-Identifier: GPL-3.0-only

MUSL_TARGET ?= $(shell uname -m)-unknown-linux-musl
NIGHTLY_CARGO ?= cargo +nightly

.PHONY: build build-static test test-musl check check-configs check-examples kani fuzz miri asan clean

build:
	cargo build --locked

build-static:
	cargo build --release --locked --target $(MUSL_TARGET)

test:
	cargo test --locked

test-musl:
	cargo test --locked --target $(MUSL_TARGET)

check:
	cargo clippy --locked --all-targets -- -D warnings
	RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --lib

check-configs:
	@for file in examples/client*.json; do \
		cargo run --quiet --locked --bin dhcp4c -- --check-config "$$file" || exit 1; \
	done
	@for file in examples/server*.json; do \
		cargo run --quiet --locked --bin dhcp4d -- --check-config "$$file" || exit 1; \
	done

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
