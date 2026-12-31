# DHCPv4 verification

The [conformance matrix](RFC-CONFORMANCE.md) lists protocol support. The
checks below cover individual invariants. Kani harnesses state their input
and loop bounds. Generated histories and Linux tests exercise behavior
outside those bounds.

## Protocol checks

| Behavior | Evidence |
| --- | --- |
| Privacy baseline | [Message tests](../src/client/messages/tests.rs) enumerate each outbound option order, check parameter membership and verify saved-address policy. [Configuration tests](../src/config/tests.rs) check both file and CLI validation. |
| Reply validation | [Client tests](../src/client/tests.rs) vary transaction ID, MAC, client identifier, address and server across client states. INIT-REBOOT requires a matching ACK. A matching NAK restarts discovery. |
| Lease clock | [Session tests](../src/client/session/tests.rs) check that the selecting REQUEST copies the last DISCOVER's `secs` and retries keep the first REQUEST's timestamp through rebinding. A queued ACK loses to expiry. |
| Timer ordering | [Lease proofs](../src/lease/proofs.rs) check duration bounds and `0 < T1 < T2 < expiry`. [Timer proofs](../src/client/proofs.rs) cover unicast renewal, broadcast rebinding, expiry and wake delays bounded by retry pacing and the next deadline. |
| Network settings | [Reply validation](../src/client/reply.rs) retains and revalidates omitted subnet, gateway and MTU on renewal. With `requireGateway`, initial and reboot ACKs need Option 3. [Wire tests](../src/wire/tests.rs) cover ignored static routes, duplicate options, nested overload and client ID echo when space runs out. |
| Pool ownership | [Allocator tests](../src/server/tests.rs) enumerate three-slot pool states for offers, grants, releases, declines, probe completion and restoration. They cover exhaustion, foreign server IDs, reservation conflicts and expiry at the clock limit. |
| Pool selection | [Server tests](../src/server/runner/tests.rs) cover configured relay paths and direct renewal of relayed leases. [Routing](../src/server/protocol/admission/routing.rs) requires a live binding for a remote renewal. [Pool configuration](../src/server/pool_config.rs) excludes infrastructure addresses from allocation. |
| IPv4 and UDP framing | The [header proof](../src/raw/frame/proofs.rs) checks IPv4 version, protocol, fragmentation, lengths and destination port for inputs up to 36 bytes. [Frame tests](../src/raw/frame/tests.rs) cover checksums and source ports. [Socket reads](../src/sys/packet_control.rs) reject truncated frames. [Control message tests](../src/sys/packet_control/tests.rs) cover missing or incomplete checksum metadata. See [RFC 791 §3.1][ipv4] and [RFC 768][udp]. |

Transaction IDs, MACs, client IDs and server IDs correlate requests and
replies. They cannot authenticate a sender. The same limit applies to
[relay admission](CONFIGURATION.md#relays), including the hop limit
([RFC 1542 §4.1.1][hops]).

## Recovery and fault handling

| Failure | Expected behavior | Evidence |
| --- | --- | --- |
| Delayed or rejected renewal | The client keeps the old binding and deadline if the proposed lease has less than a whole second left or installation fails cleanly. | [Session tests](../src/client/session/tests.rs) |
| Interrupted network update | While the old lease is live, the client rolls back a failed replacement when safe. If a step may have left partial changes or rollback fails, the client exits. Startup removes marked settings. | [Recovery tests](../src/client/runner/recovery/tests.rs), [netlink tests](../src/netlink/linux/command/tests.rs) |
| Carrier loss or lost link events | The client revalidates the lease. A failed monitor reopens with backoff up to one minute. | [Link monitor](../src/client/runner/linux/link.rs), [virtual Ethernet tests](../tests/linux_veth.rs) |
| Client or helper exit | Linux can expire the address and its source-bound route. Restoring an overridden MTU after a crash requires the recovery record. | [Lease lifetime](DEPLOYMENT.md#wan-lease-lifetime-and-conflict-detection), [virtual Ethernet tests](../tests/linux_veth.rs) |
| Failed or uncertain server commit | The server withholds replies on that interface and retries after five seconds. Confirmed leases continue to age. A successful retry preserves deadlines. The client must retransmit for a reply. | [Commit path](../src/server/runner/lane.rs), [server API tests](../tests/server_engine.rs) |
| Server restart | With persistence enabled, the server loads the durable outcome. Both backends age leases on the same boot. Across boots the first load preserves saved time remaining because downtime is unknown. | [SQLite tests](../src/server/runner/tests/sqlite.rs), [snapshot tests](../src/server/store/file/tests.rs), [restart tests](../src/server/runner/tests.rs) |
| Late server ARP result | The server releases the hold without an offer at the three-second deadline, even if a reply is queued. | [Helper tests](../src/server/runner/linux/tests.rs) |

[Lease storage](DEPLOYMENT.md#lease-storage) commits changes atomically per
interface. Power-loss durability depends on the filesystem. Sending the UDP
reply is a separate operation. On the client, kernel configuration and file
updates can fail independently.

## Linux integration

- The client and helper use a common `CLOCK_BOOTTIME` deadline. The address
  gets the remaining whole seconds in `IFA_CACHEINFO`. The default route uses
  the address as `RTA_PREFSRC`. Renewals repair missing routes and refresh
  the address lifetime.
- [Exclusive control](DEPLOYMENT.md#interface-and-lease-policy) is required.
  The client checks `IFA_PROTO` 16 on addresses and `proto dhcp` plus the
  metric on default routes. The recovery record preserves the old metric.
  Linux can ignore address marks on replacement or deletion. Removing the
  last IPv4 address can also remove unrelated routes through that interface.
- [Netlink transactions](../src/netlink/linux/command.rs) use a fixed deadline,
  kernel sender checks, matching message type and sequence, and echoed
  request headers on errors. Interrupted dumps restart from empty. The client
  bounds dump size and filters by interface, table and protocol before
  deletion. [Parser tests](../src/netlink/tests.rs) check attribute lengths
  and duplicates.
- An unknown result invalidates the command socket. Readback can resolve
  some changes, but finding an address after a lost ACK cannot establish
  that its lifetime was refreshed. [Fault injection](../src/netlink/linux/command/tests.rs)
  covers late answers, repair failures and rollback of newly added settings.
- With `acd`, [the client](../src/client/runner/linux/client_runner.rs) gives
  up a conflicting address immediately ([RFC 5227 §2.4][conflict]). Conflicts
  before and after binding delay retries by 10, 20, 40, then 80 seconds.
  One minute of continuous use resets the count. [Linux tests](../tests/linux_veth.rs)
  cover announcement spacing, delayed claims, harmless probes and DECLINE.
  Separate ARP and DHCP receive budgets cannot prevent all packet loss.

## Reproduction

The [cellrate checks](../crates/cellrate/README.md#verification) cover
per-key and grouped admission. Run `make prove-cellrate` with Z3 to check
the arithmetic model. The [Rust properties](../crates/cellrate/tests/properties.rs)
compare generated histories with an independent token bucket.

[Client properties](../src/client/session/properties.rs) compare generated
lease histories with a model of the last successful installation and check
subsecond deadlines. [Client and server properties](../src/server/runner/tests/properties.rs)
exchange encoded packets using a logical clock. They compare incremental
commits with snapshots across expiry, failed writes and restarts. These
checks and the public API tests run without a VM or elevated privileges.

```sh
cargo test --locked --test client_policy --test server_engine
PROPTEST_CASES=4096 cargo test --locked --lib -- ::properties:: client::messages
```

Run `make test` for the native suite and `make test-veth` for the Linux
network tests. The [contributor guide](../.github/CONTRIBUTING.md#local-checks)
lists prerequisites. See also the [fuzz targets](../fuzz/README.md).

### Kani and Miri

```sh
KANI_JOBS=1 ./scripts/kani.sh
nix develop .#miri --command make miri
```

On Linux, Miri checks strict provenance and symbolic alignment with an
injected netlink clock and an in-memory store. It runs boundary cases for
packet and control message sweeps and three complete server recovery
histories. Native tests run the exhaustive sweeps, all 300 histories,
directory sync, signal handling and socket polling.

[ipv4]: https://www.rfc-editor.org/rfc/rfc791.html#section-3.1
[udp]: https://www.rfc-editor.org/rfc/rfc768.html
[hops]: https://www.rfc-editor.org/rfc/rfc1542.html#section-4.1.1
[conflict]: https://www.rfc-editor.org/rfc/rfc5227.html#section-2.4
