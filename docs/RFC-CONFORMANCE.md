# DHCPv4 RFC Conformance Tracker

Tracks how the code follows the DHCP standards and how each claim is checked. It is
not a security audit. Claims are ranked by operational impact. Each row states the RFC requirement, the code,
proof or exhaustive test enforcing it, and what lies outside that check's scope.

| Rank | Claim | Requirement | Evidence & Scope |
| --- | --- | --- | --- |
| 1 | Lease expiry wins over a readable socket when a lease expires during a wait. | [RFC 2131 §4.4.5][renew] | [Session::on_packet](../src/client/session.rs) checks the deadline before applying a decoded reply. The [expiry test](../src/client/session/tests.rs) covers Renewing and Rebinding. Linux also receives a finite lifetime. The helper-loss test in [linux_veth.rs](../tests/linux_veth.rs) checks that the address and its source-bound route expire without a running client. |
| 2 | Server preserves active lease ownership and static reservations under exhaustion and spoofed `RELEASE`/`DECLINE`. | [RFC 2131 §4.3.1][discover], [§4.3.2][request], [§4.3.4][release] | `offer_and_commit_match_their_specification_in_every_state` and `release_and_decline_match_their_specification_in_every_state` in [server/tests.rs](../src/server/tests.rs) check every operation in every state of a three-slot pool; `exhausted_pool_keeps_leases_until_expiry_and_ignores_foreign_servers` in [server/tests.rs](../src/server/tests.rs) checks exhaustion, spoofed release, expiry and foreign server IDs. |
| 3 | Client binds an `ACK` only for the active transaction, expected address, and phase-appropriate server. | [RFC 2131 §4.4.1][init], [§4.4.5][renew] | `packets_bind_or_reset_only_when_every_check_matches` in [client/tests.rs](../src/client/tests.rs) delivers every combination of reply field classes to every state. Wire decoding and netlink calls are outside this test. |
| 4 | WAN raw input yields a UDP payload only after IPv4 version, protocol, length, non-fragment, port, and checksum checks pass. | [RFC 791 §3.1][ipv4], [RFC 768][udp] | `acceptance_implies_a_well_formed_frame` in [raw/frame/proofs.rs](../src/raw/frame/proofs.rs), `checksum_status_only_waives_udp_verification` in [raw/frame/tests.rs](../src/raw/frame/tests.rs) plus truncation guards in [sys.rs](../src/sys.rs). |
| 5 | Timer ticks deconfigure expired leases immediately; `Bound` renews by unicast at T1 and rebinds by broadcast at T2. | [RFC 2131 §4.4.5][renew] | `on_tick_enforces_rfc2131_lease_expiry_and_retry_bounds` in [client/proofs.rs](../src/client/proofs.rs) with symbolic elapsed time. |
| 6 | `Rebooting` binds only a matching `ACK` for the persisted address and falls back to `Init` on a matching `NAK`. | [RFC 2131 §3.2][reuse], [§4.4.2][reboot] | `packets_bind_or_reset_only_when_every_check_matches` in [client/tests.rs](../src/client/tests.rs). |
| 7 | Restoring a saved lease preserves its remaining time up to the seven-day maximum and withholds addresses displaced by reservations. | [RFC 2131 §2.2][allocation], local policy | `restore_matches_its_specification_in_every_state` in [server/tests.rs](../src/server/tests.rs) over every state of a three-slot pool, including the end of the clock. |
| 8 | Wake delay is zero at or past the phase deadline, and otherwise respects retry pacing. | [RFC 2131 §4.4.5][renew] | `leased_timeout_respects_phase_deadline_and_pacing` in [client/proofs.rs](../src/client/proofs.rs). |
| 9 | Accepted leases enforce `T1 < T2 < expiry` and clamp durations to `[60s, 7d]`. | [RFC 2131 §4.4.5][renew], local policy | `accepted_lease_is_valid_and_timers_ordered` in [lease/proofs.rs](../src/lease/proofs.rs). |
| 10 | A relayed request is answered only by a pool on the interface it arrived on that lists its relay: source address, UDP port 67, `giaddr`, and at most the pool's hop count. | [RFC 2131 §4.1][messages], [RFC 1542 §4.1.1](https://www.rfc-editor.org/rfc/rfc1542.html#section-4.1.1), local policy | `relayed_requests_reach_only_a_pool_listing_their_relay` in [server/runner/tests.rs](../src/server/runner/tests.rs); `relays_are_admitted_only_as_listed`, `relayed_requests_are_answered_only_through_listed_gateways` and `relay_configuration_is_checked` in [server/tests.rs](../src/server/tests.rs). Authorizes, does not authenticate: anyone able to send from a listed source passes. |

## Interoperability & Local Policy

- The first DHCPREQUEST starts the lease clock. Retransmissions with the same transaction ID, including the transition to rebinding, cannot extend it. The selecting REQUEST and its retries copy the last DISCOVER's `secs` field as required by [RFC 2131 section 3.1](https://www.rfc-editor.org/rfc/rfc2131.html#section-3.1). See [client session tests](../src/client/session/tests.rs) and the delayed-offer exchange in [linux_veth.rs](../tests/linux_veth.rs).
- A renewal ACK can replace a binding only after installation succeeds. If the new lifetime has less than a whole second left, the client keeps the old lease until its own deadline. See the [delayed ACK and failed install tests](../src/client/session/tests.rs).
- The client and helper use a common `CLOCK_BOOTTIME` deadline. Linux gets the remaining whole seconds as `IFA_CACHEINFO` and the leased IP as `RTA_PREFSRC` on the default route. On every renewal the client verifies the address mark and route, repairs missing settings and refreshes the lifetime. [Netlink tests](../src/netlink/linux/command/tests.rs) cover failure during repair. [Linux integration tests](../tests/linux_veth.rs) remove a route before renewal and kill the helper on a link with another address.
- **Route and address ownership:** the client must be the only manager of DHCP settings on its interface (see the [deployment guide](DEPLOYMENT.md#interface-and-lease-policy)). Its marks say where a setting came from, not who owns it.
  - The default route is marked `proto dhcp` and has its own metric (`routeMetric`, 1024 by default, never 0), so an administrator's lower-metric route wins. The address is marked with `IFA_PROTO` 16.
  - The client adds an address exclusively and checks the mark before refreshing or deleting it. Linux ignores the mark when matching a replacement or delete.
  - The recovery record keeps the route's metric, so a restart with another `routeMetric` still removes it. At startup the client removes whatever else it marked.
  - Removing an interface's last IPv4 address makes Linux delete every route through that interface, whoever added it.
  - `veth_dora_carrier_flap_crash_recovery_and_sigterm_release` and `veth_client_removes_only_what_it_marked` in [tests/linux_veth.rs](../tests/linux_veth.rs) cover each case ([netlink/message.rs](../src/netlink/message.rs), [netlink/linux/link_monitor.rs](../src/netlink/linux/link_monitor.rs)).
- **Netlink transactions:** each request is one `&mut` transaction with a deadline fixed when it starts, on a socket connected to the kernel with strict request checking.
  - **Answers:** an answer counts only if the kernel sent it, it is one whole message of the expected type and sequence number, and an error echoes the request's header. A cut-short answer is never read.
  - **Dumps:** a dump must end with a success status and may hold at most `MAX_DUMP_MESSAGES` messages. Any message marked interrupted makes it start again from empty. The kernel filters dumps and the client filters them again. The client's checks of interface, table and protocol decide what it deletes.
  - **Failures:** typed by where they arose (`TransactionError`): not sent, rejected by the kernel, unknown (no valid answer, including a receive failing with `ENOBUFS`), or not applied (read back after an unknown outcome).
  - **Unknown outcomes:** the next transaction uses a new socket, so no late answer can match a reused sequence number. Every change is read back, and a failed install removes only what it added.
  - **Compound changes:** these report whether they left the interface unchanged or may have left part of themselves (`ConfigError`). A partial renewal is fatal, and the next start removes everything marked.
  - **Link changes:** a lost link notification means the link may have changed networks, so the lease is revalidated. A failing link monitor is reopened after a growing delay, up to a minute.
  - See [netlink/message.rs](../src/netlink/message.rs) and [netlink/linux/command.rs](../src/netlink/linux/command.rs), with fault injection in [command/tests.rs](../src/netlink/linux/command/tests.rs).
- **Netlink attributes:** an attribute the client reads must have its exact size and appear once; the rest stay unread ([netlink/tests.rs](../src/netlink/tests.rs)).
- **Static routes ignored (TunnelVision):** Options 33 and 121 never install or override routes; with `requireGateway`, initial and reboot ACKs must supply Option 3, while renewals and rebindings may retain the existing validated gateway ([wire/tests.rs](../src/wire/tests.rs)).
- **Option 52 (Overload):** rejected by default; opt-in via `acceptOverload`, with a shared duplicate-option check and nested overload forbidden ([wire/decoder.rs](../src/wire/decoder.rs), [RFC 2132 §9.3](https://www.rfc-editor.org/rfc/rfc2132.html#section-9.3)).
- **Lease bounds:** durations `< 60s` are rejected and durations `> 7d` (including infinite leases) are clamped to 7 days ([lease.rs](../src/lease.rs), [RFC 2131 §3.3](https://www.rfc-editor.org/rfc/rfc2131.html#section-3.3)).
- **Renewal option retention:** renewals retain and revalidate omitted subnet, gateway, and MTU fields ([reply.rs](../src/client/reply.rs)).
- **Client Identifier echo:** best-effort when a reply packet is near the wire limit ([RFC 6842 §3](https://www.rfc-editor.org/rfc/rfc6842.html#section-3)).
- The [server](../src/server/pool_config.rs) requires explicit exclusions for the server, router or relay gateway inside a dynamic range. Reservations cannot use those addresses. The [routing code](../src/server/protocol/admission/routing.rs) selects a relay pool using the sender, UDP port, `giaddr` and hop limit. Direct renewals from a remote subnet require the client’s active binding.
- With conflict detection enabled, the [ARP helper channel](../src/server/runner/linux/helper.rs) accepts a result only before the three-second deadline. A timed-out probe releases its address without an offer, even when a reply is already queued. [Socket tests](../src/server/runner/linux/tests.rs) exercise the exact deadline and a deadline crossed while reading.

## Proof Boundaries

Kani harnesses check bounded symbolic models, with their limits stated on each harness; the following remain outside symbolic proof scope and are covered by integration tests, fuzzing ([fuzz/README.md](../fuzz/README.md)), or deployment policy:

- **Unauthenticated DHCPv4 origin ([RFC 3118 §1.1](https://www.rfc-editor.org/rfc/rfc3118.html#section-1.1)):** XID, MAC, Option 61, and `server_id` correlate replies but do not cryptographically authenticate servers, clients, or relays.
- With persistence enabled, the [runner](../src/server/runner/lane.rs) commits the binding before sending its ACK as described in [RFC 2131 §3.1](https://www.rfc-editor.org/rfc/rfc2131.html#section-3.1). [SQLite tests](../src/server/runner/tests/sqlite.rs) cover transaction rollback, independent row aging, locking and failed writes. [Restart tests](../src/server/runner/tests.rs) cover failed saves, quarantine, same-boot aging, reservation changes, shorter leases and address reuse. Across boots the server retains each saved remaining lifetime because the device may lack a trusted clock. Power-loss durability depends on the underlying filesystem.
- **Kernel & netlink timing:** The [transaction tests](../src/client/runner/recovery/tests.rs), [expiry tests](../src/client/session/tests.rs) and [virtual Ethernet tests](../tests/linux_veth.rs) cover renewal rollback, expiry ordering and carrier flaps. Scheduling latency and kernel failures during rollback remain runtime boundaries.
- With `acd` enabled the client follows [RFC 5227 sections 2.1–2.4](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1) for probes, announcements and ongoing detection. It relinquishes a conflicting address immediately under section 2.4(a). Both probe and post-bind conflicts count toward the retry delay (10, 20, 40, then 80 seconds). A minute of continuous address use resets the count. [Linux integration tests](../tests/linux_veth.rs) cover delayed claims, announcement spacing, harmless probes and DHCPDECLINE after binding. ARP and DHCP have separate receive budgets. Packet loss under sustained overload can still hide a claim.

## Reproduction

The [client properties](../src/client/session/properties.rs) drive the same
[session](../src/client/session.rs) as the Linux runner. Generated histories
check transaction IDs, renewal and rebinding destinations, server changes,
failed installations and lease expiry against an independent model. A
separate property checks subsecond waits at T1, T2 and expiry.

The [client and server properties](../src/server/runner/tests/properties.rs) exchange
encoded packets between `Session` and `Server` using a logical clock and
an in-memory lease store. They cover shared server identifiers, restarts,
renewal, rebinding, release and rejected requests. One property compares
lease state and expiry with an independent model after each event in
a generated sequence. Another checks that failed writes leave confirmed
leases unchanged and that successful incremental commits match full snapshots
across expiration, restart and uncertain commits.
[Server API tests](../tests/server_engine.rs) cover probe ownership, deadlines,
failed grants, renewals, releases, declines, conflict quarantine, idle retries
and restart without a final flush. These checks run as part of `cargo test` without
a VM, network access or elevated privileges. To run just these properties
with more generated cases, use

```sh
PROPTEST_CASES=4096 cargo test --locked --lib ::properties::
```

For symbolic checks and Miri, use

```sh
KANI_JOBS=1 ./scripts/kani.sh
nix develop .#miri --command make miri
```

On Linux, Miri checks the library with strict provenance and symbolic
alignment checks. It uses an injected clock for netlink transactions and an
in-memory store for restart tests. Packet and control message sweeps use
boundary cases and the recovery simulation runs three complete histories.
Run `make test` natively for the exhaustive sweeps, all 300 histories and
Linux operations such as directory sync, signal handling and socket polling.

[allocation]: https://www.rfc-editor.org/rfc/rfc2131.html#section-2.2
[reuse]: https://www.rfc-editor.org/rfc/rfc2131.html#section-3.2
[messages]: https://www.rfc-editor.org/rfc/rfc2131.html#section-4.1
[discover]: https://www.rfc-editor.org/rfc/rfc2131.html#section-4.3.1
[request]: https://www.rfc-editor.org/rfc/rfc2131.html#section-4.3.2
[release]: https://www.rfc-editor.org/rfc/rfc2131.html#section-4.3.4
[init]: https://www.rfc-editor.org/rfc/rfc2131.html#section-4.4.1
[reboot]: https://www.rfc-editor.org/rfc/rfc2131.html#section-4.4.2
[renew]: https://www.rfc-editor.org/rfc/rfc2131.html#section-4.4.5
[ipv4]: https://www.rfc-editor.org/rfc/rfc791.html#section-3.1
[udp]: https://www.rfc-editor.org/rfc/rfc768.html
