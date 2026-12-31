# dhcp4 examples

These set up a Linux router that gets its address from an ISP and leases
addresses to a LAN and a guest network, using all four daemons. None of them
runs as root. For a setup without a router, see
[the test between two hosts](#test-between-two-hosts).

| File | Use it for |
| --- | --- |
| [client-wan.json](client-wan.json) | [The connection to the ISP](#router-wan-client) |
| [server-lan.json](server-lan.json) | [The LAN and guest networks](#router-lan-server) |
| [server-relay.json](server-relay.json) | [Two subnets behind a DHCP relay](#two-subnets-behind-a-dhcp-relay) |
| [client.json](client.json), [server.json](server.json) | [A test between two hosts](#test-between-two-hosts) |

From the repository root, `make check-examples` validates the client and server
files and tests a lease between the last two in memory. It needs no root access
and also runs on macOS. The [configuration reference](../docs/CONFIGURATION.md)
explains every setting and its default.

## Router: accounts and permissions

Each daemon has its own account and only the permissions in this table, so none
of them runs as root:

| Daemon | Account ID | Needs to start | Keeps while running |
| --- | --- | --- | --- |
| `dhcp4c` | 990 | `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW` | Nothing |
| `dhcp4net` | 991 | `CAP_NET_ADMIN` | `CAP_NET_ADMIN` |
| `dhcp4d` | 992 | `CAP_NET_BIND_SERVICE` | Nothing |
| `dhcp4arp` | 993 | `CAP_NET_RAW` | Nothing |

Build with `cargo build --release --locked`, then run these steps as root from
the repository root. You only need root for this setup. If an ID is taken, choose
another and change it in the example files too.

1. Create the accounts, each with a group of the same name.

   ```sh
   for account in dhcp4c:990 dhcp4net:991 dhcp4d:992 dhcp4arp:993; do
     useradd --system --user-group --no-create-home --shell /usr/sbin/nologin \
       --uid "${account#*:}" "${account%:*}"
   done
   ```

2. Install the programs and settings. `setcap` gives a program its permissions
   whoever runs it, so the file modes let only its own account run it.

   ```sh
   for daemon in dhcp4c dhcp4net dhcp4d dhcp4arp; do
     install -o root -g "$daemon" -m 0750 "target/release/$daemon" /usr/local/bin/
   done
   install -m 0755 target/release/dhcp4ctl /usr/local/bin/
   setcap cap_net_bind_service,cap_net_raw+ep /usr/local/bin/dhcp4c
   setcap cap_net_admin+ep /usr/local/bin/dhcp4net
   setcap cap_net_bind_service+ep /usr/local/bin/dhcp4d
   setcap cap_net_raw+ep /usr/local/bin/dhcp4arp
   install -d -m 0755 /etc/dhcp4
   install -m 0644 examples/client-wan.json examples/server-lan.json /etc/dhcp4/
   install -d -o dhcp4d -g dhcp4d -m 0700 /var/lib/dhcp4d
   ```

   Repeat the `install` and `setcap` commands to upgrade a program.

3. Create the directories under `/run` at every boot, before the daemons start.
   Each socket's directory admits only the daemon that connects to it.

   ```sh
   install -d -o dhcp4c -g dhcp4c -m 0755 /run/dhcp4c
   install -d -o dhcp4net -g dhcp4c -m 0750 /run/dhcp4net
   install -d -o dhcp4d -g dhcp4d -m 0750 /run/dhcp4d
   install -d -o dhcp4d -g dhcp4arp -m 0750 /run/dhcp4arp
   ```

The daemons run in the foreground. To start them at boot, use any service manager
that can run a program as another user and restart it when it exits. `dhcp4c` exits
if it loses `dhcp4net`, and `dhcp4arp` exits when `dhcp4d` does.

Steps 2 and 3 are not needed if you start each daemon with `sudo` instead, such as
`sudo target/release/dhcp4net --config examples/client-wan.json`. It creates its
directories and switches to its account before it reads anything from the network.

## Router: WAN client

[client-wan.json](client-wan.json) requests an address from the ISP on `eth0`.

```json
{
  "iface": "eth0",
  "acd": true,
  "requireGateway": true,
  "denyCidrs": ["192.168.50.0/24", "192.168.60.0/24"],
  "stateFile": "/run/dhcp4c/state",
  "leaseFile": "/run/dhcp4c/lease.json",
  "netHelper": {
    "socket": "/run/dhcp4net/socket",
    "clientUid": 990,
    "helperUid": 991
  }
}
```

| Setting | Effect |
| --- | --- |
| `acd` | Checks that no other host uses the address, before and after binding it. |
| `requireGateway` | Refuses a lease that names no router. Otherwise the client would set the address but have no route to the internet. |
| `denyCidrs` | Refuses a lease that conflicts with the LAN or guest network. |
| `stateFile` | Restores interface settings after a crash on the same boot. The default [anonymous profile](../docs/RFC-7844.md) then starts fresh discovery. |
| `leaseFile` | Publishes the lease, including DNS servers, for other services to read. |
| `netHelper` | Leaves network changes to `dhcp4net`, so the program that reads the ISP's packets cannot make them itself. |

Start `dhcp4net` first, then `dhcp4c` in another terminal. Both use the same file.

```sh
sudo -u dhcp4net /usr/local/bin/dhcp4net --config /etc/dhcp4/client-wan.json
sudo -u dhcp4c /usr/local/bin/dhcp4c --config /etc/dhcp4/client-wan.json
```

`dhcp4c` does not change your DNS settings. Read the DNS servers your ISP supplied
from the lease file:

```sh
jq .dnsServers /run/dhcp4c/lease.json
```

## Router: LAN server

[server-lan.json](server-lan.json) serves a LAN on `eth1` and a guest network
on `eth2`. Give the interfaces the static addresses `192.168.50.1/24` and
`192.168.60.1/24`.

```json
{
  "leaseDir": "/var/lib/dhcp4d",
  "control": true,
  "arpProbe": true,
  "arpHelper": {
    "socket": "/run/dhcp4arp/socket",
    "serverUid": 992,
    "helperUid": 993
  },
  "pools": [
    {
      "iface": "eth1",
      "server": "192.168.50.1",
      "cidr": "192.168.50.0/24",
      "start": "192.168.50.100",
      "end": "192.168.50.199",
      "lease": "12h",
      "router": "192.168.50.1",
      "dns": ["192.168.50.1"],
      "domain": "home.arpa",
      "reservations": [
        { "mac": "02:00:00:00:00:10", "ip": "192.168.50.10" }
      ]
    },
    {
      "iface": "eth2",
      "server": "192.168.60.1",
      "cidr": "192.168.60.0/24",
      "start": "192.168.60.100",
      "end": "192.168.60.199",
      "lease": "1h",
      "router": "192.168.60.1",
      "dns": ["192.168.60.1"]
    }
  ]
}
```

| Setting | Effect |
| --- | --- |
| `leaseDir` | Saves leases in SQLite so they survive a restart. Set `leaseBackend` to `"file"` for text snapshots. |
| `control` | Lets root query the server with `dhcp4ctl`. |
| `arpProbe`, `arpHelper` | Checks through `dhcp4arp` that an address is unused before offering it. |
| `router`, `dns` | Advertises the router as gateway and DNS server. Run a DNS resolver there or use another resolver's address. |
| `domain` | Gives LAN clients the domain `home.arpa`. |
| `reservations` | Always gives the device with that MAC the same address. Replace the example MAC. |

Start `dhcp4d` first, then `dhcp4arp` in another terminal. Both use the same file.

```sh
sudo -u dhcp4d /usr/local/bin/dhcp4d --config /etc/dhcp4/server-lan.json
sudo -u dhcp4arp /usr/local/bin/dhcp4arp --config /etc/dhcp4/server-lan.json
```

Check that `arpProbe` is `ready`:

```sh
sudo /usr/local/bin/dhcp4ctl status
```

The server only assigns addresses. Set up forwarding, NAT and firewall rules
between the networks separately.

## Test between two hosts

Connect two Linux hosts or VMs to an isolated network. Use one DHCP server
on that link. If an existing server already assigns addresses there, run
only the client and expect a lease from that server's pool.

| Host | Example settings | Before starting |
| --- | --- | --- |
| Server | [server.json](server.json) | Bring up `eth1` with the static address `192.168.50.1/24`. |
| Client | [client.json](client.json) | Bring up `eth0` without another service managing IPv4 on it. |

The server hands out `192.168.50.100` through `192.168.50.199` for 12 hours.

```json
{
  "pools": [
    {
      "iface": "eth1",
      "server": "192.168.50.1",
      "cidr": "192.168.50.0/24",
      "start": "192.168.50.100",
      "end": "192.168.50.199",
      "lease": "12h"
    }
  ]
}
```

The client checks that no other host uses its address (`acd`).

```json
{
  "iface": "eth0",
  "acd": true
}
```

Replace the interface names in the files and commands as needed. On each
host, run `cargo build --release --locked` from the repository root and create
an account for the daemon to switch to.

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin dhcp4
```

1. Start the server. Leave it running in the foreground.

   ```sh
   sudo target/release/dhcp4d --config examples/server.json --run-as "$(id -u dhcp4)"
   ```

2. Start the client on the other host. It takes several seconds to
   [check for address conflicts](../docs/DEPLOYMENT.md#wan-lease-lifetime-and-conflict-detection).

   ```sh
   sudo target/release/dhcp4c --config examples/client.json --run-as "$(id -u dhcp4)"
   ```

3. In another terminal on the client, check the assigned address.

   ```sh
   ip -4 address show dev eth0
   ```

   With a fresh server, look for `inet 192.168.50.100/24`. The lease lasts
   12 hours. The example gives the client local connectivity without
   adding a default route or assigning DNS servers.

4. Press Ctrl+C in the client terminal to release the lease. Repeat the
   `ip` command to confirm the address is gone, then stop the server.

## Two subnets behind a DHCP relay

[server-relay.json](server-relay.json) serves two remote networks from
`10.0.0.10` on `eth0`. Configure the relay at `10.0.0.2` to forward
requests from both links. The relay supplies a different gateway address
for each link. Both subnets need routes to the server for renewals, and
the server needs routes back through `eth0`. See [relay settings](../docs/CONFIGURATION.md#relays).

```json
{
  "pools": [
    {
      "iface": "eth0",
      "server": "10.0.0.10",
      "cidr": "192.168.10.0/24",
      "lease": "12h",
      "router": "192.168.10.1",
      "relays": [{ "source": "10.0.0.2", "gateway": "192.168.10.1" }]
    },
    {
      "iface": "eth0",
      "server": "10.0.0.10",
      "cidr": "192.168.20.0/24",
      "lease": "12h",
      "router": "192.168.20.1",
      "relays": [{ "source": "10.0.0.2", "gateway": "192.168.20.1" }]
    }
  ]
}
```
