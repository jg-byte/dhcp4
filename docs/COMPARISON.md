# BusyBox udhcp, dnsmasq and dhcp4

A router usually needs two DHCP jobs. On the WAN it asks the ISP for an
address. On the LAN it hands out addresses to devices. **BusyBox udhcp and
dhcp4 cover both jobs. dnsmasq covers the LAN side and can also provide DNS.**

A common combination is [OpenWrt's `udhcpc` client][openwrt-client] on the WAN
and [dnsmasq on the LAN][openwrt-router]. You can also pair `dhcp4c` with
dnsmasq or `dhcp4d` with another client.

## Feature comparison

Here, udhcp means the [BusyBox DHCP applets][bb], including `udhcpc` and
`udhcpd`. BusyBox and [dnsmasq][dns] builds can omit optional features.
The tables compare capabilities, without ranking throughput, memory use or
reliability.

| Client and server roles | BusyBox udhcp | dnsmasq | dhcp4 |
| --- | --- | --- | --- |
| Obtain an IPv4 address on the WAN | [`udhcpc`][bb-client] | Separate client required | `dhcp4c` |
| Apply WAN addresses and routes | Run a program on lease events | Handled by the WAN client | Linux netlink, directly or through `dhcp4net` |
| Check the offered address | Optional `udhcpc -a` ARP check | Handled by the WAN client | Optional ARP probes, announcements and monitoring while bound |
| Assign IPv4 addresses on the LAN | [`udhcpd`][bb-server] | Built in | `dhcp4d` |
| Serve multiple networks | One interface and range per `udhcpd` process | Multiple interfaces and ranges | Multiple pools, one direct subnet per interface plus configured relay subnets |
| Forward requests to another server | Separate [`dhcprelay` applet][bb-features] | [`--dhcp-relay`][dns-man] | Accepts requests from configured relays. No forwarding agent |
| IPv6 | Optional [`udhcpc6` client][bb-v6] | DHCPv6 server and router advertisements | IPv4 only |

| LAN features | BusyBox udhcp | dnsmasq | dhcp4 |
| --- | --- | --- | --- |
| Address reservations | [MAC address][bb-config] | MAC address, client ID or hostname | MAC address |
| Server conflict checks | ARP checks during allocation | ICMP ping by default | Optional ARP helper for directly connected clients |
| DNS | Advertise DNS servers | DNS cache and forwarding, local names from leases | Advertise DNS servers |
| DHCP options | Named and numeric options | Options selected by tags, host and vendor class | Typed pool settings including gateway, DNS, NTP, MTU and encrypted resolver discovery |
| Network boot | Boot server and filename options | PXE, proxy DHCP and TFTP | No network boot options |
| Lease storage | Periodic lease file, with an optional [write after each ACK][bb-ack] | [Lease file or external lease script][dns-man] | In memory by default. With `leaseDir`, [save changes before ACK](../src/server/store/lease_store.rs) |
| Inspect leases | [`dumpleases`][bb-dump] reads the saved file | Lease file or lease event script | `dhcp4ctl` queries the running server over an optional control socket |
| Configuration | Client flags and event program, server [text file][bb-config] | [Flags and configuration files][dns-man], `--test` for syntax checks | [JSON files](../examples/README.md) or flags, `--check-config` for offline validation |

## Choosing a setup

- **BusyBox udhcp** fits firmware that already has BusyBox and a program
  for applying network settings.
- **dnsmasq** is a good fit when a device should get both a lease and a
  local DNS name, or when clients need network boot support.
- **dhcp4** fits Linux systems that manage DNS separately and want a DHCPv4
  client that applies its own network settings. The [deployment guide](DEPLOYMENT.md)
  covers per-client rate limits, socket activation and optional helpers.

The main reason to choose the supervised dhcp4 configuration is to separate
who parses DHCP packets from who can change the network. Only `dhcp4net`
needs permission to install WAN addresses and routes. On the LAN, `dhcp4d`
chooses and saves leases, while `dhcp4arp` can check a candidate on its own
link. A stopped ARP helper prevents fresh direct offers. Existing leases
can renew while the helper restarts. This separation costs extra processes
and requires a launcher that can pass sockets.

Switching from dnsmasq to `dhcp4d` replaces the IPv4 address service.
If clients use dnsmasq for DNS, keep a resolver available and advertise
its address in the pool. Run only one DHCP server on the example LAN.

[openwrt-client]: https://github.com/openwrt/openwrt/blob/main/package/network/config/netifd/files/lib/netifd/proto/dhcp.sh
[openwrt-router]: https://github.com/openwrt/openwrt/blob/main/include/target.mk#L47-L55
[bb]: https://github.com/mirror/busybox/tree/master/networking/udhcp
[bb-client]: https://github.com/mirror/busybox/blob/master/networking/udhcp/dhcpc.c#L1083-L1109
[bb-server]: https://github.com/mirror/busybox/blob/master/networking/udhcp/dhcpd.c
[bb-features]: https://github.com/mirror/busybox/blob/master/networking/udhcp/Config.src
[bb-v6]: https://github.com/mirror/busybox/blob/master/networking/udhcp/d6_dhcpc.c
[bb-config]: https://github.com/mirror/busybox/blob/master/examples/udhcp/udhcpd.conf
[bb-ack]: https://github.com/mirror/busybox/blob/master/networking/udhcp/dhcpd.c#L769-L792
[bb-dump]: https://github.com/mirror/busybox/blob/master/networking/udhcp/dumpleases.c
[dns]: https://thekelleys.org.uk/dnsmasq/doc.html
[dns-man]: https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html
