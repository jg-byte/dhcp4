# dhcp4

[![CI on main](https://github.com/jg-byte/dhcp4/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/jg-byte/dhcp4/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![Dependency security (cargo-deny)](https://github.com/jg-byte/dhcp4/actions/workflows/deny.yml/badge.svg?branch=main)](https://github.com/jg-byte/dhcp4/actions/workflows/deny.yml?query=branch%3Amain)
[![CodeQL](https://github.com/jg-byte/dhcp4/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/jg-byte/dhcp4/actions/workflows/codeql.yml?query=branch%3Amain)
[![Latest release](https://img.shields.io/github/v/release/jg-byte/dhcp4)](https://github.com/jg-byte/dhcp4/releases/latest)

dhcp4 is a minimal DHCPv4 implementation for Linux, written in Rust. It
includes a client, a server and tools for configuring interfaces, detecting
address conflicts and managing leases.

Privacy by design is a project goal. The client follows the
[DHCPv4 anonymity profile in RFC 7844](docs/RFC-7844.md) by default.
The server limits [persistent lease data](docs/DEPLOYMENT.md#lease-storage)
to what it needs to honor leases and prevent premature address reuse after
a restart.

> [!IMPORTANT]
> **dhcp4 is pre-1.0 and has not had a security audit.** It may have bugs or missing
> features, and breaking changes are expected before 1.0. Use it at your own risk.

## Programs

| Program | Role | Function |
| --- | --- | --- |
| `dhcp4c` | Client | Leases an address for one interface; sets the address and default route |
| `dhcp4net` | Client helper, optional | Makes network changes for `dhcp4c`; never reads packets |
| `dhcp4d` | Server | Leases addresses on one or more interfaces; supports reservations, DNS, NTP and relays |
| `dhcp4arp` | Server helper, optional | Checks that an address is unused before `dhcp4d` offers it |
| `dhcp4ctl` | Server management | Prints status, pools and leases as JSON and can [reload reservations](docs/DEPLOYMENT.md#live-reservation-changes) when enabled |

The [Rust library](src/lib.rs) provides a [client session](docs/CONFIGURATION.md#client-sessions)
and an [embedded server](docs/CONFIGURATION.md#embedded-server). Both work with
a caller-supplied clock and transport.

## Privileges

Each daemon drops unneeded capabilities before processing packets. With
[sockets passed in](docs/DEPLOYMENT.md#socket-activation), `dhcp4d` and `dhcp4arp`
drop all capabilities. The table shows the requirements when daemons open
their own sockets.

| Daemon | To start | While running |
| --- | --- | --- |
| `dhcp4c` with `dhcp4net` | `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW` | None |
| `dhcp4c` alone | `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`, `CAP_NET_ADMIN` | `CAP_NET_RAW`, `CAP_NET_ADMIN` |
| `dhcp4net` | `CAP_NET_ADMIN` | `CAP_NET_ADMIN` |
| `dhcp4d` | `CAP_NET_BIND_SERVICE` | None |
| `dhcp4arp` | `CAP_NET_RAW` | None |

| Started as | Result |
| --- | --- |
| Unprivileged account with these capabilities | Runs as that account |
| Root, with an account in the settings or `--run-as` | Switches to that account |
| Root, with no account | Refuses to start, unless given `--allow-root` |

Details: [deployment guide](docs/DEPLOYMENT.md#privileges).

## Install

- Linux 5.18 or later
- 64-bit only: x86-64, ARM64 or RISC-V (RISC-V is not tested)

Download `dhcp4-<arch>-linux.tar.gz` from the [latest release](https://github.com/jg-byte/dhcp4/releases/latest).
Each archive includes the programs in `bin/` and their license notices in
`share/doc/dhcp4/THIRD_PARTY_NOTICES/`. For example, on x86-64, run

```sh
tar -xzf dhcp4-x86_64-linux.tar.gz
dhcp4-x86_64-linux/bin/dhcp4c --help
```

To install from source, use [Rust 1.100.1 or later](Cargo.toml) and a C compiler
for the target platform. Cargo builds the bundled SQLite library.

```sh
cargo install --locked --git https://github.com/jg-byte/dhcp4
```

## Configuration

Set [`leaseDir`](docs/DEPLOYMENT.md#lease-storage) to persist server leases in
SQLite. For existing text snapshots, also set `leaseBackend` to `"file"`.
Omitting `leaseDir` keeps the server in memory.

| Daemon option | Effect |
| --- | --- |
| `--config FILE` | Reads settings from a JSON file |
| `--check-config FILE` | Validates the file and exits; needs no privileges |
| `--run-as UID` | Account to switch to when started as root |
| `--allow-root` | Keeps running as root |

| Example settings | Daemons | Use |
| --- | --- | --- |
| [client-wan.json](examples/client-wan.json) | `dhcp4c`, `dhcp4net` | Router's ISP connection |
| [server-lan.json](examples/server-lan.json) | `dhcp4d`, `dhcp4arp` | LAN and guest network |
| [server-relay.json](examples/server-relay.json) | `dhcp4d` | Two routed subnets sharing one server address |

Installation and start commands: [examples](examples/README.md).

## Documentation

- [Examples](examples/README.md)
- [Configuration reference](docs/CONFIGURATION.md)
- [Deployment guide](docs/DEPLOYMENT.md)
- [DHCPv4 RFC conformance matrix](docs/RFC-CONFORMANCE.md)
- [RFC 7844 privacy baseline and coverage](docs/RFC-7844.md)
- [Verification and fault handling](docs/VERIFICATION.md)
- [Compare with udhcp and dnsmasq](docs/COMPARISON.md)
- [Report a vulnerability](.github/SECURITY.md) · [GPL-3.0-only](LICENSE)

## Contributing

[Report a bug or suggest a feature](https://github.com/jg-byte/dhcp4/issues/new/choose).
Patches are welcome. The [contribution guide](.github/CONTRIBUTING.md)
covers local checks and the [one-time contributor agreement](docs/CLA.md).
