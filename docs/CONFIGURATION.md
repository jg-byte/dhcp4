# Configuration

Both daemons read one JSON file passed with `--config`. Check it first with
`--check-config`, which needs no root access and changes nothing. Unknown
settings are errors. The [examples](../examples/README.md) show complete files.

## Client (`dhcp4c`)

Only `iface` is required. The settings also have command-line flags, such as
`--require-gateway` for `requireGateway`. `dhcp4c --help` lists them.

| Setting | Default | What it does |
| --- | --- | --- |
| `iface` | required | The interface to configure. |
| `requireGateway` | `false` | Accepts a new lease only if it names a router. Without this, a lease that names none still sets the address but adds no default route, so the host cannot reach the internet through it. Turn it on for an internet connection. Leave it off on an isolated network. |
| `denyCidrs` | `[]` | Refuses a lease that conflicts with any of these networks. List your LAN networks so that an address from the ISP cannot clash with them. |
| `acd` | `false` | Asks the network whether another host already uses the address before taking it, and keeps watching while the lease lasts. Adds four to seven seconds to startup. |
| `routeMetric` | `1024` | Priority of the default route. Linux prefers the route with the lowest metric. |
| `noDefaultRoute` | `false` | Skips installing the DHCP default route. The advertised gateway still appears in `leaseFile` and is checked against `requireGateway` and `denyCidrs`. The command-line flag is `--no-default-route`. |
| `acceptMtu` | `false` | Applies the packet size (MTU) the server suggests, if it is between 1280 and 1500. |
| `stateFile` | none | Saves the lease so a restarted client can recover it. Valid until the next reboot, so keep it under `/run`. |
| `leaseFile` | none | Writes the current lease as JSON, including DNS servers and domain, for other programs to read. |
| `mac` | unchanged | Sets the interface's MAC address before requesting a lease. |
| `hostname` | not sent | Host name to send to the server. |
| `vendorClass` | not sent | Vendor class to send. Some ISPs require a particular value. |
| `clientId` | not sent | Client identifier to send, in hex. |
| `acceptOverload` | `false` | Accepts replies that carry extra options in the server name and boot file fields (option 52). Turn it on only if your server does this. |
| `netHelper` | none | Makes network changes through [`dhcp4net`](DEPLOYMENT.md#netlink-helper). Takes the `socket` that joins them and the user IDs they run as, `clientUid` and `helperUid`. |

Started as root, `dhcp4c` creates the directories for `stateFile` and `leaseFile`
for its account if they are missing. Otherwise they must already exist.

To renew early, send `SIGUSR1` to the running client, for example
`kill -USR1 "$client_pid"`. The client keeps the address while it asks the
server for a new lease. Without an answer, the usual retries, rebinding and
expiry still apply. Signals during acquisition, renewal or rebinding and
within five seconds of a renewal request are ignored. If you manage routes
yourself, keep the server reachable for unicast renewal and release.

## Server (`dhcp4d`)

| Setting | Default | What it does |
| --- | --- | --- |
| `pools` | required | The networks to serve, described below. |
| `leaseDir` | none | Directory for saved leases. Without it, a restart forgets them. Created if missing when `dhcp4d` starts as root. |
| `arpProbe` | `false` | Checks through [`dhcp4arp`](DEPLOYMENT.md#conflict-probing) that an address is unused before offering it. |
| `arpHelper` | none | The `socket` that joins `dhcp4d` and `dhcp4arp`, and the user IDs they run as, `serverUid` and `helperUid`. |
| `control` | `false` | Answers [`dhcp4ctl`](DEPLOYMENT.md#lease-inventory) queries at `/run/dhcp4d/control`, or on a socket passed by a launcher. |
| `allowReservationReload` | `false` | Lets root and the server user [change in-range reservations](DEPLOYMENT.md#live-reservation-changes). Requires `control`. |
| `inventoryUid` | none | A non-root account that may also list current leases. Requires `control`. |

### Pools

| Setting | Default | What it does |
| --- | --- | --- |
| `iface` | required | The interface to serve. |
| `server` | required | Reachable IPv4 address of this server, advertised as Option 54. |
| `cidr` | required | The clients' network, such as `192.168.50.0/24`. For an on-link server, `mask` can instead specify the prefix of the network containing `server`. |
| `lease` | required | How long a lease lasts, from `60s` to `7d`. Units are `s`, `m`, `h` and `d`. |
| `start`, `end` | chosen from `cidr` | First and last address to hand out. Set both or neither. Every address in the range must be a usable host. |
| `router` | not sent | Default gateway for clients. Without it, they get no route to other networks. |
| `dns` | not sent | DNS servers for clients. |
| `ntp` | not sent | Time servers for clients. |
| `domain` | not sent | Domain name for clients. |
| `mtu` | not sent | Packet size (MTU) for clients, from 576 to 9000. |
| `dnr` | not sent | An encrypted DNS resolver, as `priority:name:address`, such as `1:dns.example.net:192.168.50.1`. |
| `preserveClientName` | `false` | Keeps valid DHCPREQUEST Option 12 names in memory for [named inventory](DEPLOYMENT.md#lease-inventory). |
| `reservations` | `[]` | Fixed assignments, each with a nonzero unicast `mac` and a unique `ip`. Each MAC can appear once per pool. |
| `exclusions` | `[]` | Addresses in the dynamic range to leave out of allocation and probing. Each must be unique and cannot have a reservation. Explicitly exclude any server, router, relay gateway or relay source inside the range. |
| `reservationsOnly` | `false` | Offers and renews leases only for MACs listed in this pool's `reservations`. An empty list disables allocation. MAC addresses can be spoofed. |
| `relays` | `[]` | DHCP relays allowed to forward requests, each with a `source` and a `gateway`. See [Relays](#relays). |
| `hops` | `4` | The most relays a request may pass through, up to 16. |

On each interface, put the directly attached pool first if there is one.
Every subsequent pool must list relays. Client networks on the same
interface must be disjoint. Keep all server and relay source addresses on
the interface out of dynamic allocation and reservations, including those
used by other pools. If the first pool has an off-subnet server address,
all pools on that interface require a relay for acquisition.

For example, to keep two infrastructure addresses out of the range, set
`"exclusions": ["192.168.50.110", "192.168.50.111"]`. In a `--pool`
argument, use `exclude=192.168.50.110,exclude=192.168.50.111`. Add
`reservationsOnly=true` to limit that pool to reserved clients.
After a restart, previously granted leases that no longer qualify remain
held until release or expiry. Wait for those claims to clear before
assigning the addresses to infrastructure.

### Relays

A relay forwards requests from a network the server isn't connected to. In a
pool for that network, set `source` to the address the relay sends from and
`gateway` to its address on the clients' network. A request must match both.

```json
"relays": [{ "source": "192.168.50.2", "gateway": "192.168.70.1" }]
```

The [relay example](../examples/server-relay.json) serves two client networks
from `10.0.0.10`. Both use the same relay source. The relay puts its address
on the client's link in `giaddr` to distinguish the networks. For a server
outside the client subnet, specify `cidr` and at least one relay. The default
range leaves room for the first relay gateway. Use an explicit range or
exclusions for additional gateways within that range.

Clients need a route to `server` for unicast renewals and releases. The
server needs routes back to the relay gateways and client addresses through
the receiving interface. Set `router` to the clients' gateway if DHCP should
provide their default route. Local ARP probes cannot reach relayed networks.

For a direct request from a remote subnet, the source must match `ciaddr`
on UDP port 68. A renewal requires a live binding for that client. A
reservation alone cannot authorize it. A client can release its own claim
or use DHCPINFORM to request configuration. Filter the link to prevent
spoofing client and relay addresses.

## Migrating Rust callers

### Client sessions

Replace direct `State` construction and `on_reply` calls with
[`Session`](../src/client/session.rs). The session owns its client identity,
network policy, active transaction and installed lease. Start with
`Session::new(config, previous_ip, InstallPolicy::default())`. Pass `None`
for discovery. A saved address starts INIT-REBOOT and requires confirmation
before use.

- Pass times from a single nondecreasing boot clock to `on_timer`, `on_packet`
  and `Pending::install`. Supply a fresh `TransactionId` when requested.
- Call `on_timer(now, input, fresh)` with `TimerInput::default()` to advance
  the session or `TimerInput::RETRY` when a retransmission is due. Set
  `input.manual_renewal` to request an early renewal, even if a retry is
  due on the same wakeup.
- Send the returned `Transmission` using `tx.request.encode(mac, tx.secs, identity, prl)`.
  Feed decoded packets to `on_packet` for validation.
- On `Received::Apply`, call `pending.install(now, update)` after any conflict
  probe. Return `Ok(true)` from the update callback only when the new
  settings have been installed. Dropping the proposal leaves the current
  binding unchanged.
- Inspect the session with `phase()`, `transaction_id()`, `offer()` and
  `live_lease(now)`. Use `TransactionId::get()` for a raw wire ID.
- On carrier loss, call `reset()`. For a graceful shutdown, send RELEASE
  for the live lease before resetting. Remove any settings returned by
  `reset()`, `Timer::Expired` or `Received::Deconfigure`.

The [client policy tests](../tests/client_policy.rs) demonstrate acquisition,
reboot recovery and rejected installations through the public API.

### Server pools

In [`PoolConfig`](../src/server.rs), replace `subnet_mask` with `subnet`.
Parse the client CIDR into a `ClientSubnet` and the server address into a
`ServerIdentifier`. An existing `UnicastIpv4` server address converts with
`.into()`. When constructing `PoolStatistics`, set `remote_subnet` to
`Some(subnet)` for an off-subnet server and `None` for an on-link server.

`Pool::handle` and `Pool::handle_probed` accept directly attached clients
only. For relays and remote clients, call
[`Pool::handle_from`](../src/server/protocol.rs) with the decoded packet,
`Origin { source, hops }`, the monotonic timestamp and either
`Assign::Directly` or `Assign::AfterProbe`. Take `source` from the receiving
UDP socket and `hops` from the BOOTP header.
