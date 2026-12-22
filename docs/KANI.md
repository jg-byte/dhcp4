# Kani model checking

These are bounded checks of specific functions, not a verification of the whole
program. The harnesses below check selected properties of packet handling, lease
timers, state transitions and Linux networking. The runner checks
`kani::cover!` witnesses for reachability. [Fuzzing](../fuzz/README.md) and
unit tests exercise larger packets and longer event sequences.

Kani covers the arithmetic core: checksums and frame lengths, lease timers,
rate limiting, subnet masks and length-prefixed option framing. Server lease
lifetimes only measure elapsed time against a length, so they cannot
overflow and need no proof.
Properties over a small number of input classes are checked by exhaustive
unit tests instead:

- every lease pool operation (offer, commit, release, decline, restore) in
  every state of a three-slot pool, including at the end of the clock;
- every client state against every combination of reply field classes;
- string, hex, MAC address, interface name and parameter request list
  parsers over every byte value or every short input;
- single-byte corruption of a frame, ARP conflict rules, netlink
  acknowledgements, relay addresses and reply option filtering.

| Module | Harness | Property checked |
| :--- | :--- | :--- |
| [`wire`](../src/wire/proofs.rs) | `option82_suboptions_are_validated_and_echoed_verbatim` | `Option82::from_bytes` agrees with an independent byte-stream framing specification through eight bytes and stores accepted payloads verbatim. |
| [`wire::dnr`](../src/wire/dnr/proofs.rs) | `dnr_encode_respects_rfc9463_lengths_and_never_panics` | RFC 9463 Option 162 DNR encoder enforces DNS label/TLV bounds, exact `data_len` headers, and null-terminated wire ADNs (with `kani::cover!` non-vacuity). |
| [`raw`](../src/raw/proofs.rs) | `acceptance_implies_a_well_formed_frame` | For up to 36 arbitrary bytes, the structural parser returns the exact IPv4 header and UDP segment, with valid bounds, no fragmentation and the requested port. Includes a witness for IP options with trailing padding. |
| [`raw`](../src/raw/proofs.rs) | `wrap_then_unwrap_recovers_the_payload` | Round-trip with a symbolic four-byte payload, addresses and ports; reject an adjacent wrong port. |
| [`netlink`](../src/netlink/proofs.rs) | `netlink_carrier_parser_never_panics` | Walking any datagram of up to 40 bytes of packed netlink messages stays in bounds. |
| [`netlink`](../src/netlink/proofs.rs) | `off_subnet_compares_exactly_the_prefix_bits` | A gateway is off-link exactly when its first `prefix` bits differ from the address, and always for a host route, for every address, gateway and prefix. |
| [`lease`](../src/lease/proofs.rs) | `accepted_lease_is_valid_and_timers_ordered` | Lease durations below 60 seconds are rejected, durations above seven days are clamped, timers remain ordered, and initial retries stay within 3–65 seconds. Renewal retries have a 60-second minimum and otherwise round half the remaining time down. The harness checks both regimes with widened arithmetic. |
| [`lease`](../src/lease/proofs.rs) | `validate_lease_enforces_all_invariants_end_to_end` | End-to-end `validate_lease` enforces `OP_BOOTREPLY`, `xid`, `mac`, `server_id`, usable unicast IPv4 (allowing CGNAT, rejecting 6to4/APIPA/loopback/multicast), and gateway/MTU bounds. |
| [`client`](../src/client/proofs.rs) | `on_tick_enforces_rfc2131_lease_expiry_and_retry_bounds` | Timer transitions immediately deconfig expired leases from any lease-holding state (`Bound`/`Renewing`/`Rebinding`), strictly enforce `T1 < T2 < lease_secs`, and ensure `Requesting` terminates back to `Init` at `MAX_REQUEST_RETRIES`. |
| [`client`](../src/client/proofs.rs) | `leased_timeout_respects_phase_deadline_and_pacing` | Each leased phase requests a wake by its deadline and returns zero at or after that deadline. Renewing and Rebinding also respect the retransmit wait. |
| [`client`](../src/client/proofs.rs) | `pacer_enforces_backoff_and_never_overflows` | `PacerState` is always due before first TX (including at `t == 0` on early boot), never overflows, and enforces exact RFC 2131 backoff intervals. |
| [`server::rate_limit`](../src/server/rate_limit/proofs.rs) | `gcra_enforces_burst` | From any start time, including the end of the clock, the GCRA pacer admits exactly its burst and then one packet per emission interval. |
| [`server::rate_limit`](../src/server/rate_limit/proofs.rs) | `gcra_never_overflows` | `Gcra` never overflows for any emission interval, burst and arrival times. |
| [`server`](../src/server/proofs.rs) | `pool_new_validates_config_invariants` | `Pool::new` rejects inverted ranges, `> MAX_POOL_SIZE`, `server_id` inside `[pool_start, pool_end]`, invalid subnet masks, out-of-subnet or network/broadcast pool endpoints, and out-of-range MTU. |

Coverage-guided fuzz targets complement these bounded proofs; see
[fuzz/README.md](../fuzz/README.md).

The [RFC conformance tracker](RFC-CONFORMANCE.md) ranks ten protocol claims by impact and records the proof scope and remaining gaps.

## Running Locally

Run one of these commands from the repository root. The runner uses Podman
by default. The image builds the pinned upstream Kani revision with its own
Rust nightly and takes CBMC from a checksum-verified release archive.
The released Kani 0.68 compiler predates this crate’s minimum Rust version.
Cargo fetches locked dependencies before the offline proof run.

The runner checks Kani’s JSON report for a complete, nonempty run, matching
harness filters and a witness for every cover goal. Local runs use one solver
worker to limit peak memory. Set `KANI_JOBS=2` to match CI.
Set `CARGO_CACHE_VOLUME` to reuse an existing Cargo home volume.

```sh
make kani
CONTAINER_ENGINE=docker make kani
./scripts/kani.sh --harness gcra_enforces_burst
```

To repeat the WAN framing checks with one solver worker and a 2 GiB container limit:

```sh
KANI_JOBS=1 KANI_MEMORY_LIMIT=2g ./scripts/kani.sh \
  --harness acceptance_implies_a_well_formed_frame \
  --harness wrap_then_unwrap_recovers_the_payload
```
