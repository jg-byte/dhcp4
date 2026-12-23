# dhcp4 fuzz targets

The Kani harnesses (`src/**/proofs.rs`) check bounded inputs. These libFuzzer
targets explore larger packets, pool layouts and event sequences.

| Target | What it checks |
| --- | --- |
| [decode](fuzz_targets/decode.rs) | Compares decoded options with an independent TLV walker and checks Option 82 framing. |
| [reply_roundtrip](fuzz_targets/reply_roundtrip.rs) | Models reply layout and space limits, then decodes the encoded reply. |
| [server](fuzz_targets/server.rs) | Advances time through request sequences and checks pool invariants, replies and lease persistence. |
| [wan_receive](fuzz_targets/wan_receive.rs) | Sends two IPv4 datagrams through the raw parser, decoder and WAN policy with independent checksum states. |
| [arp_ipc](fuzz_targets/arp_ipc.rs) | Checks ARP helper message encoding and probe state transitions. |

Check all five targets without a sanitizer runtime with
`cargo check --locked --manifest-path fuzz/Cargo.toml --bins` from the repository root.
`make fuzz` builds the same targets with sanitizers in a pinned Linux
container. To exercise one target with the same toolchain, run

```sh
./scripts/fuzz.sh run wan_receive -max_total_time=60
```

The [runner](../scripts/fuzz.sh) uses Podman by default. Set
`CONTAINER_ENGINE=docker` for Docker. It fetches locked dependencies
before disabling networking for the build and run. It mounts the source
read-only and writes new inputs to `fuzz/corpus/` and failures to
`fuzz/artifacts/`. The WAN target also reads the [checked-in seeds](seeds/wan_receive/).

## Run locally

Use Linux with nightly Rust and cargo-fuzz. From the repository root,
choose a target.

```sh
cargo +nightly fuzz run decode -- -max_total_time=600
cargo +nightly fuzz run reply_roundtrip -- -max_total_time=600
cargo +nightly fuzz run server -- -max_total_time=600
cargo +nightly fuzz run wan_receive -- -max_total_time=600
cargo +nightly fuzz run arp_ipc -- -max_total_time=600
```

To replay a failure from the same directory, pass the artifact path printed
by libFuzzer to the matching target. For example, replace `HASH` with the
server crash identifier.

```sh
cargo +nightly fuzz run server fuzz/artifacts/server/crash-HASH
```
