# Running dhcp4 on Linux

For a first run, see the [client and server examples](../examples/README.md).
This guide covers privileges, the helpers and socket activation. Each daemon reads its JSON file at startup.

## Interface and lease policy

Give `dhcp4c` exclusive control of DHCP-assigned IPv4 settings on its
interface. Linux marks such as `proto dhcp`, metric 1024 and address protocol
16 can also be set by systemd-networkd. They cannot identify which program
installed a route.

The client omits hostname, vendor class and client ID by default. It ignores
static route options. Configure `denyCidrs` for networks that must remain
separate from the uplink. `stateFile` enables recovery after a restart and
`leaseFile` publishes lease metadata, including DNS servers, for other services.

`dhcp4d` separates pools by interface and can serve configured relays. Each
pool supports MAC reservations, DNS, NTP and encrypted resolver discovery
(RFC 9463). The default rate limiter paces requests per pool and per MAC.
Set `leaseDir` to save leases before acknowledging them. Library users can
provide their own [rate limiter](../src/server/rate_limit.rs) and lease store
through `RateLimiter` and `LeaseStore`.

See [lease privacy](PRIVACY.md) for the data saved on disk, cleanup on
idle networks and limits on inventory access.

### Changing reservations or lease duration

With `leaseDir` enabled, a restart preserves unexpired leases on each
served subnet. If a new reservation displaces a lease on a managed address,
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

Each daemon drops the rest before it reads anything from the network, and sets
`no_new_privs` so it cannot regain them. If a launcher
[passes the sockets in](#socket-activation), `dhcp4net`, or `dhcp4c` without it, still
needs `CAP_NET_ADMIN`. The others need nothing. `dhcp4d` and `dhcp4arp` then
leave any capabilities as they are, so grant none.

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

To display client-advertised names, set `"preserveClientName": true` on
each selected pool and run `dhcp4ctl inventory --names`. This returns version
2 with an optional `hostname` on bound rows. The same inventory permissions
apply. Plain `inventory` still returns version 1 without names. Names are
untrusted and may identify people. See [lease privacy](PRIVACY.md).

The CLI checks every inventory page before printing the result. Each page
reflects the state at the time of its request. Leases and reservations can
change between pages.

## Live reservation changes

Set `"control": true` and `"allowReservationReload": true` on the server.
For inline settings, use `--control --allow-reservation-reload`. Only root
and the server UID can make changes. The inventory reader stays read-only.

Save a complete reservation list for each pool you want to update in a
private file such as `reservations.json`. Identify each pool by its
interface and server address.

```json
{
  "pools": [{
    "iface": "eth1",
    "server": "192.168.50.1",
    "reservations": [
      { "mac": "02:00:00:00:00:01", "ip": "192.168.50.100" }
    ]
  }]
}
```

Run `dhcp4ctl reload-reservations reservations.json`. The client reads the
file locally. A single request can contain 1 to 32 pools and up to 192 KiB
of JSON. Use `"reservations": []` to clear a pool. Omitted pools keep their
settings. The server validates the whole request before applying any change.
Unknown keys, duplicate or unknown pools, invalid addresses and invalid MACs
fail the entire operation. Success returns `"applied": true`.

The daemon handles one batch at a time. A DHCP packet or another control
request cannot observe a partially applied batch. If two writers update the
same pool, the last successful replacement wins. Coordinate writers to
avoid overwriting each other's changes.

You can reserve a client's current IP for its MAC. A change that would move
an active client, displace a holder or change a quarantine fails without
changing any pool. The command exits nonzero and prints a result like this.

```json
{"version":2,"applied":false,"error":"conflict","interface":"eth1","server":"192.168.50.1","address":"192.168.50.100","state":"bound","remainingSeconds":3570}
```

The address is the blocking claim. Its state may also be `offered`,
`probing` or `quarantined`. A renewal can extend the reported time.
Wait for release or expiry before retrying.

With ARP probing, the direct pool's startup range and reservations define
which addresses the helper may probe. You can remove and restore a permitted
reservation. An address outside that set returns `requiresRestart`, even
while the helper is disconnected. Update the server and helper settings
together and restart both to expand the set.

Changes affect the running server only. Keep the corresponding `reservations`
in your startup configuration for permanent assignments. The server never
rewrites that file.

If a restart removes a reserved address outside the dynamic range, the
server keeps its outstanding lease or decline in the interface snapshot
while it still serves that subnet. The address stays out of inventory and
allocation. A reload that tries to add it back reports `quarantined` until
the original client releases the lease or the saved timeout expires.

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
  reboot. Renewals can retain the previous gateway. `acceptMtu` permits MTU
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
