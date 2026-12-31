# Running dhcp4 on Linux

For a first run, see the [client and server examples](../examples/README.md).
This guide covers privileges, the helpers and socket activation. Each daemon reads its JSON file at startup.

## Interface and lease policy

Give `dhcp4c` exclusive control of DHCP-assigned IPv4 settings on its
interface. Linux marks such as `proto dhcp`, metric 1024 and address protocol
16 can also be set by systemd-networkd. They cannot identify which program
installed a route.

The [anonymous profile](RFC-7844.md) is the default. It omits host name,
vendor class and client ID. A restart cleans up saved settings and starts
fresh discovery. For networks that require identification, select the
[standard profile](CONFIGURATION.md#client-dhcp4c) explicitly.

Both profiles ignore static route options. Configure `denyCidrs` for networks
that must remain separate from the uplink. `stateFile` enables crash cleanup.
`leaseFile` publishes lease metadata, including DNS servers, for other services.

`dhcp4d` separates pools by interface and can serve configured relays. Each
pool supports MAC reservations, DNS, NTP and encrypted resolver discovery
(RFC 9463). The default rate limiter paces requests per pool and per MAC.

### Lease storage

Set `leaseDir` or `--lease-dir DIR` to preserve leases across server restarts.
Use a private local directory owned by the server account. Without it,
a restarted server can reassign an address that a client still holds.

- **SQLite** is the default. The server opens `leases.sqlite3` exclusively.
  Use `dhcp4ctl` for live inventory. Each transaction updates only changed
  addresses on one interface. A second server cannot open the same database.
- **File** uses `<interface>.leases` text snapshots. Set `"leaseBackend": "file"`
  or `--lease-backend file` to use this format, including existing snapshots.

Both backends keep one record per interface and IP address, with the lease
state and timing information needed to determine when reuse is safe.
Active and retired leases include the MAC address and any client identifier
(option 61) for ownership checks. Quarantine records for declines and
address conflicts omit both fields. Neither backend stores client host
names or a lease history.

Keep the formats in separate directories. On Linux both backends lock the
lease directory for the lifetime of the store, including before the first
grant. A second server cannot use that directory. The daemon refuses to
start with a different backend's data present. It does not migrate data.
It also rejects empty files, malformed lease rows and duplicate addresses
in a text snapshot. A valid snapshot with no leases has a boot header.
Starting in an empty directory while clients still hold valid leases could
cause address reuse.

The server commits lease changes for one interface together. It then
updates the live allocator and inventory before sending any ACK. Offers
and pending ARP probes are temporary and do not survive a restart.

If a commit fails or its outcome is uncertain, the server pauses DHCP
replies on that interface and retries after five seconds. Other interfaces
can continue serving clients. Inventory shows the last confirmed leases
as they age. A successful retry publishes the changes without extending
their deadlines. Clients must retransmit to receive a reply. If the server
restarts first, it loads the last transaction that reached durable storage.

The server removes expired bindings and quarantines at startup and while
running, even for interfaces removed from the configuration. If an interface
returns before expiry, its remaining leases and quarantines still apply.

Both backends age leases using elapsed boot time. After a reboot, the first
load preserves the saved time remaining because downtime is unknown. When
a boot ID is available, the store records the new time before serving clients.
Further restarts on that boot count elapsed time even after a crash.
Library users can supply a [custom lease store](CONFIGURATION.md#lease-stores)
and a [rate limiter](../src/server/rate_limit.rs).

### Changing subnets, reservations or lease duration

With `leaseDir` enabled, temporarily removing a subnet from an interface
preserves its leases and quarantines. Restoring the subnet on that interface
before expiry keeps those addresses protected for the remaining time.

If a new reservation displaces a lease on a managed address,
`dhcp4ctl` shows it as `quarantined` until the original client releases it
or the lease expires. The client can acquire its new address in the meantime.

Shortening the lease duration changes what the server advertises on new
leases and renewals. The server keeps the previous expiry as a minimum for
reuse in case the client misses a renewal ACK. The remaining time in
inventory can therefore exceed the new lease duration.

## Privileges

No daemon needs root, a launcher or a service manager. This is the least each one
works with:

| Daemon | To start | Keeps |
| --- | --- | --- |
| `dhcp4c` with `dhcp4net` | `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW` | Nothing |
| `dhcp4c` alone | Those and `CAP_NET_ADMIN` | `CAP_NET_ADMIN`, `CAP_NET_RAW` |
| `dhcp4net` | `CAP_NET_ADMIN` | `CAP_NET_ADMIN` |
| `dhcp4d` | `CAP_NET_BIND_SERVICE` | Nothing |
| `dhcp4arp` | `CAP_NET_RAW` | Nothing |

Each daemon drops unneeded capabilities and sets `no_new_privs` before
processing packets. Startup fails if the daemon cannot verify those settings.
Launchers that restrict system calls must allow `capget`, `capset` and `prctl`
during startup.

With [socket activation](#socket-activation), only the process configuring
the interface needs `CAP_NET_ADMIN`. That is `dhcp4net` or, without a helper,
`dhcp4c`. All other daemons drop every capability, including any granted by
the launcher.

### Without root

Start each daemon as its own account, with the capabilities above set on the
program file or granted by a service manager. The
[router example](../examples/README.md#router-accounts-and-permissions) has the
commands. Create the directories for leases, state and sockets first. The daemon
that listens on a socket must own its directory, and nobody outside the directory's
group may enter:

| Directory | Owner | Group |
| --- | --- | --- |
| Of `netHelper.socket` | `dhcp4net` | `dhcp4c` |
| Of `arpHelper.socket` | `dhcp4d` | `dhcp4arp` |
| `/run/dhcp4d`, for `control` | `dhcp4d` | `dhcp4d`, or the group of `inventoryUid` |

### Starting as root

Each daemon creates its missing directories, though not their parents, and switches
to an account: `netHelper.clientUid`, `netHelper.helperUid`, `arpHelper.serverUid`
or `arpHelper.helperUid`, or the one given with `--run-as`.

- The account must be in `/etc/passwd`. The daemon takes its primary group and
  no others.
- With no account set, a daemon refuses to run as root. `--allow-root` overrides
  this. It still drops the capabilities, but can change any file root owns.
- Only root may be able to write to a socket's directory. Only the daemon at the
  other end can connect.

## Checking a lease

With `"control": true`, run
`dhcp4ctl lease --iface eth1 --address 192.168.50.100` to inspect an
address in the example pool. Each entry in `items` has a `state` of
`free`, `probing`, `offered`, `bound` or `quarantined`. Its `leasequery`
field reports `active` for a binding and `unassigned` for any other
managed state. An address outside the pools on a known interface returns
an error with `leasequery` set to `unknown`.

## Pool capacity

With control enabled, `dhcp4ctl pools` shows the client `cidr` and
`serverId` separately. `dhcp4ctl statistics --pools` includes `cidr` for
pools whose server is outside the client network. Use a matching version
of `dhcp4ctl` for those pools. `dynamicFree` counts free addresses available
to unreserved clients. `excluded` and `reservationsOnly` show the pool policy.
The ordinary `dhcp4ctl pools` free count also includes unused reservations.

The counters start at zero when the server starts. `exhaustions` counts
searches that ran out of dynamic addresses. `allocationFailures` includes
those searches, unavailable reservations and failed live probes. A repeated
DISCOVER waiting for its probe and clients ignored by reservations-only
policy do not count as failures.

## Lease inventory

A monitor can read current bindings without access to the lease directory.
To enable this, add `"control": true` and `"inventoryUid": 912` to the server
configuration. Substitute a dedicated non-root account ID. The server rejects
its own UID, and a named ARP helper must use a different UID too.

`dhcp4d` listens at `/run/dhcp4d/control`. Started as root, it lets only root and
`inventoryUid` connect. Otherwise the [directory](#without-root) decides who can.
If a launcher passes the
[control listener](#socket-activation) instead, limit directory traversal and socket write access to the accounts
that need to connect. For example, use a dedicated group with a directory
mode of `0750` and socket mode of `0660`. The kernel supplies the peer UID
at connection time. Keep connected descriptors private.

Run `dhcp4ctl inventory` as the monitor. The JSON object has `version` set
to `1` and a `leases` array. Each entry includes the interface, address,
state, reservation flag and remaining seconds. A bound lease can include a
MAC. A quarantined address has no MAC. The response omits client IDs and
reservation owners. Treat the output as device data and avoid logging it.

The monitor cannot look up clients by MAC or client ID. Other accounts with
socket access can still read status, counts and redacted address states.
Root and the server account can request inventory without `inventoryUid`.
Only those two accounts can search by identity in ordinary lease queries.

Enable `preserveClientName` per pool to include valid Option 12 names from
acknowledged DHCPREQUESTs in `dhcp4ctl inventory --names` (version 2).
Only bound rows may include `hostname`. Names are untrusted and stay in
memory until the binding ends, its MAC or client ID changes, or the server
restarts. Plain inventory stays at version 1.

## Live reservation changes

Enable `control` and `allowReservationReload` or pass
`--control --allow-reservation-reload`. Only root and the server UID can
run `dhcp4ctl reload-reservations FILE`. The inventory reader stays read-only.

Supply the complete reservation list for each selected pool in a private file.
When multiple pools share an interface and server address, include the
client `cidr` for each one. Omitting it in that case returns `ambiguousPool`
and leaves the entire batch unchanged.

```json
{
  "pools": [{
    "iface": "eth1",
    "server": "192.168.50.1",
    "cidr": "192.168.50.0/24",
    "reservations": [
      { "mac": "02:00:00:00:00:01", "ip": "192.168.50.100" }
    ]
  }]
}
```

The server applies all listed pools together or rejects the request.
An unresolved lease commit on any listed interface rejects the whole
request with `storageUnavailable`. Retry after storage recovers.
You can change reservations in the dynamic range, including reserving a
client's current address. Keep out-of-range entries unchanged. Adding,
removing or reassigning one returns `requiresRestart`. An empty list clears
a pool with no out-of-range reservations. Omitted pools stay unchanged.

A conflicting probe, offer, lease or quarantine returns `conflict` with
the address, state and remaining seconds. Removing a reservation in a dynamic
pool leaves the lease and its renewal rights intact. A `reservationsOnly`
pool refuses removal while the address has a live claim. Exclusions apply
to reloads too. Change exclusions or the pool mode at restart. The command
exits nonzero on refusal.

Each request covers 1 to 32 pools and up to 192 KiB. Changes last until
restart. Update the startup configuration to keep them.

## Socket activation

This is optional. A launcher can open the sockets instead, so that the daemon
never holds the capabilities to do so. Every process except `dhcp4ctl` supports
the `LISTEN_FDS` convention that systemd introduced. The launcher creates the sockets and passes them as descriptors 3, 4, ... with
`LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` identifying their roles.

| Name | Socket | Goes to |
| --- | --- | --- |
| `dhcp.<iface>`, or just `<iface>` | UDP, bound to `0.0.0.0:67` on the interface (`SO_BINDTODEVICE`), `SO_BROADCAST` set | `dhcp4d` |
| `arp.<iface>` | `AF_PACKET`, `SOCK_RAW`, `ETH_P_ARP`, bound to the interface. Lock the ARP filter when using `arpHelper` | `dhcp4arp` |
| `arp-ipc` | `AF_UNIX` `SOCK_SEQPACKET` listener bound to `arpHelper.socket` | `dhcp4d`, with `arpHelper` |
| `arp-ipc` | one end each of an `AF_UNIX` `SOCK_SEQPACKET` socket pair | `dhcp4d` and `dhcp4arp`, with `arpProbe` alone |
| `control` | `AF_UNIX` `SOCK_SEQPACKET`, bound and listening | `dhcp4d`, with `--control` |
| `netcfg` | `AF_UNIX` `SOCK_SEQPACKET`, bound and listening | `dhcp4net` |
| `dhcp.<iface>` | UDP, bound to `0.0.0.0:68` on the interface (`SO_BINDTODEVICE`), `SO_BROADCAST` set | `dhcp4c` |
| `packet.<iface>` | `AF_PACKET`, `SOCK_RAW`, `ETH_P_IP`, bound to the interface, with `dhcp4c`'s receive filter locked | `dhcp4c` |
| `arp.<iface>` | `AF_PACKET`, `SOCK_RAW`, `ETH_P_ARP`, bound to the interface, with the ARP-only filter locked | `dhcp4c`, with `acd` |

With these sockets, `dhcp4d` and `dhcp4arp` need no capabilities. For `dhcp4c`,
delegate network changes to `dhcp4net`, which retains `CAP_NET_ADMIN`.
Each service rejects missing, unexpected or incorrectly configured sockets.
`dhcp4d` never accepts an `arp.<iface>` socket, even with probing enabled.

## WAN lease lifetime and conflict detection

`dhcp4c` counts from the first DHCPREQUEST using `CLOCK_BOOTTIME`. It sets
finite Linux address lifetimes and makes the lease address the default
route's preferred source. A renewal refreshes the lifetime and repairs a
missing route. If the client or helper dies, Linux can expire the address
and its route without either daemon. The kernel does not expire the MTU or
files. The recovery record allows the next client to restore the MTU.

With `--acd`, allow four to seven seconds for the randomized probes and final
wait before binding, in addition to DHCP exchange time. Two announcements
follow two seconds apart. While bound, the client watches for another MAC
claiming the address, withdraws the lease and sends DHCPDECLINE on conflict.
An ordinary probe from a new host does not displace the current holder.

## Netlink helper

Use `dhcp4net` to keep `CAP_NET_ADMIN` in a process that never parses DHCP
packets. Give both services the same read-only client configuration. Match
the user IDs to two separate non-root service accounts.

```json
{
  "iface": "eth0",
  "acd": true,
  "netHelper": {
    "socket": "/run/dhcp4net/socket",
    "clientUid": 990,
    "helperUid": 991
  }
}
```

- Start `dhcp4net --config client.json`, then `dhcp4c --config client.json`, each
  as its own account or [as root](#privileges). A launcher can instead start
  `dhcp4net` as `helperUid` with only `CAP_NET_ADMIN` and an inherited `netcfg`
  listener at the configured path. Protect the settings and listener directory
  from writes by either account.
- The helper accepts one connection from `clientUid` at a time. A new
  authorized connection replaces the previous one. A malformed request ends
  the connection.
- Before reading DHCP packets, `dhcp4c` checks the kernel credentials on the
  helper's greeting, its interface index and route metric. The listener's
  own credentials can belong to the service manager. The client drops
  `CAP_NET_ADMIN` and sends all changes, including release, through the helper.
- The helper enforces the configured interface, route metric, MAC and denied
  networks. `requireGateway` requires a router in the initial lease and on
  reboot. Renewals can retain the previous gateway. With `noDefaultRoute`,
  the client checks the gateway and omits it from network changes. The
  helper rejects attempts to install a route but can still remove a route
  recorded under earlier settings. `acceptMtu` permits MTU
  changes only within 1280–1500, including rollback. The client skips
  overrides when the original MTU falls outside this range.
- Restart the helper after interface removal, rename or loss of link events.
  A lost reply can mean a partially applied change, so the client exits and
  recovers on restart. Upgrade both services together. Protocol version 2
  uses an absolute expiry and requires a shared boot clock.
- Without inherited sockets, the client opens its UDP and packet sockets as
  its own UID, drops its capabilities and applies the same seccomp rules as
  for inherited sockets. This preserves nftables `meta skuid` attribution.
  Allow `capget`, `capset`, `prctl` and `seccomp` at startup.

## A client without capabilities

With its sockets passed in and `dhcp4net` making its changes, `dhcp4c` needs
no capabilities. The launcher passes `dhcp.<iface>`, `packet.<iface>` and,
with `acd`, `arp.<iface>`. Before binding each packet socket, attach its
[classic BPF receive filter](../src/raw/filters.json) and lock it with
`SO_LOCK_FILTER`. Each instruction is `[code, jt, jf, k]`. The Nix package
exposes these programs as `clientFilters.dhcp` and `clientFilters.arp`.

- `packet.<iface>` receives only unfragmented IPv4 UDP datagrams from port 67
  to port 68 (`dhcp4::raw::DHCP_CLIENT_FILTER`).
- `arp.<iface>` receives only ARP frames (`dhcp4::raw::ARP_FILTER`).

The client verifies each socket's type, interface, protocol and locked
filter before applying changes. It keeps the packet socket for its lifetime
and drains it before each new acquisition.

### Socket restrictions

A process can still send traffic through sockets it inherited. On Linux 7.2,
an unprivileged process with these descriptors can rebind a packet socket,
choose a different outbound device, set socket options or copy descriptors.
After startup and before reading packets, `dhcp4c` installs a seccomp filter
to constrain the sockets for the lifetime of the process.

| ID | Property | How |
| --- | --- | --- |
| SOCK-01 | No new sockets but the `NETLINK_ROUTE` link monitor it reopens after lost events | `socket`, `socketpair`, `accept` refused; the launcher's seccomp profile refuses other families from the start |
| SOCK-02 | The provided sockets cannot be rebound | `bind` refused on their descriptors |
| SOCK-03 | Receive filters cannot be removed or replaced | `SO_LOCK_FILTER`, and `setsockopt` refused on their descriptors |
| SOCK-04 | No option or device operation widens them | `setsockopt` and `ioctl` refused on their descriptors |
| SOCK-05 | Nothing leaves through another interface | `sendto` on a packet socket only without a destination; `sendmsg` and `sendmmsg` refused on all three; `SO_BINDTODEVICE` keeps UDP's `sendto` on its interface |
| SOCK-06 | Outgoing traffic stays within scope | UDP from port 68 on the WAN; frames on the WAN (see below) |
| SOCK-07 | Descriptors cannot be copied past these rules or taken from elsewhere | `dup`, `dup2`, `dup3`, `fcntl(F_DUPFD*)`, `pidfd_getfd`, `io_uring`, `ptrace`, `process_vm_*`, `execve` refused |
| SOCK-08 | Nothing in its life needs more | sockets are provided once and kept; a lost `dhcp4net` stops it rather than reconnecting |

The rules match the low 32 bits of each descriptor. A system call using
another architecture's table stops the process.

The client writes Ethernet headers directly so its initial DHCP broadcasts
can use 0.0.0.0 as the source before an address is assigned. The packet
sockets can still send arbitrary frames on the WAN. To limit their contents,
apply an egress filter with `tc` or an nftables `netdev` hook.

The [Linux integration tests](../tests/linux_veth.rs) exercise the rules with
traffic on a second interface and run the client through lease acquisition,
carrier loss, recovery, address conflict and shutdown.

## Conflict probing

Enable `"arpProbe": true` on directly attached LANs to have `dhcp4arp` check each
new address before `dhcp4d` offers it. It is off by default.
The [server](../src/server/runner/linux/helper.rs) chooses the address.
The [helper](../src/arp/engine.rs) limits probes to each interface's direct
range and reservations. Its reply carries only a request token and the
outcome. Use the same read-only JSON for both processes.

Add these fields to the
[server example](../examples/server.json), using your own service UIDs.

```json
{
  "arpProbe": true,
  "arpHelper": {
    "socket": "/run/dhcp4arp/socket",
    "serverUid": 992,
    "helperUid": 993
  }
}
```

1. Validate the full file with both `dhcp4d --check-config server.json` and
   `dhcp4arp --check-config server.json`. Each helper requires a configuration
   that enables it. Use distinct non-root UIDs and an absolute socket path.
2. Start `dhcp4d --config server.json` as `serverUid` or [as root](#privileges).
   It listens for the helper.
3. Start `dhcp4arp --config server.json` as `helperUid` or as root. It opens one
   ARP socket per directly attached interface and locks a filter on each that
   accepts only ARP. It opens one Unix connection. The server checks the connecting UID and the
   helper checks the kernel-supplied sender UID on every request.
4. With `"control": true`, `dhcp4ctl status` reports `arpProbe`
   as `ready` when connected or `helper lost` while waiting. Supervise the
   helper so it reconnects after either process restarts.

A launcher can instead start each daemon as its own account and pass the
[sockets above](#socket-activation). Protect the `arp-ipc` listener's directory
from writes by either account, give only the helper's group access to the socket,
and lock the [ARP filter](../src/raw/filters.json) on each `arp.<iface>` socket.

For a launcher that starts both processes together, omit `arpHelper` and
pass one end of a connected `arp-ipc` socket pair to each. This also works
with `--arp-probe`. Restart the pair together to replace that channel.

### Allocation and failure behavior

- An address another host answers for is quarantined for 10 minutes, and the
  next one is probed, up to three per DISCOVER.
- A completed probe with no ARP conflict allows an offer. A refusal, an
  error or a missing helper reply after three seconds releases the hold
  without an offer.
- If the helper exits, `dhcp4d` keeps renewing existing bindings and stops
  offering fresh direct addresses until a helper is available.
- Relayed clients are on another link, which cannot be probed from here: they
  are offered addresses without probing.
- A static reservation says who may use an address, not that it is unused. With
  probing, a reserved client with no binding gets its address through DISCOVER,
  like any other client.
