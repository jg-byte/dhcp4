// SPDX-License-Identifier: GPL-3.0-only

//! The protocol between `dhcp4c` and its netlink helper, `dhcp4net`.
//!
//! `dhcp4c` parses packets from the link, so it should hold as little
//! authority as possible. Linux checks `CAP_NET_ADMIN` on the process that
//! sends each `rtnetlink` change, so a socket opened by a privileged process
//! is not enough. Instead `dhcp4net`, running as its own user with only
//! `CAP_NET_ADMIN`, makes the changes, and `dhcp4c` asks for them over an
//! `AF_UNIX` `SOCK_SEQPACKET` connection to the listener `dhcp4net` inherits.
//! `dhcp4net` checks each request against its own copy of `dhcp4c`'s settings
//! ([`Policy`]), so a compromised `dhcp4c` can change no more than a hostile
//! DHCP server could already make it ask for: the addresses, default route and
//! MTU of its one interface, with its own route metric.
//!
//! Each message is one datagram of fixed size; there is no framing to get
//! wrong. Integers are big-endian. Fields a kind does not use, and padding,
//! must be zero. A message of the wrong size, version or kind, or with a
//! nonzero unused byte, is refused whole: each side treats the other's
//! messages as untrusted.
//!
//! On accepting `dhcp4c`, `dhcp4net` sends a [`Hello`] of [`HELLO_LEN`] bytes:
//!
//! | Offset | Size | Field                                   |
//! | ------ | ---- | --------------------------------------- |
//! | 0      | 1    | version, [`VERSION`]                    |
//! | 1      | 1    | kind: `0x80` hello                      |
//! | 2      | 2    | zero                                    |
//! | 4      | 4    | the interface index it changes          |
//! | 8      | 4    | the route metric it installs routes with |
//!
//! A request is [`REQUEST_LEN`] bytes:
//!
//! | Offset | Size | Field                                                   |
//! | ------ | ---- | ------------------------------------------------------- |
//! | 0      | 1    | version, [`VERSION`]                                    |
//! | 1      | 1    | kind: 1 link up, 2 set MAC, 3 purge, 4 apply, 5 clear, 6 set MTU |
//! | 2      | 6    | set MAC: the address                                    |
//! | 8      | 4    | apply, clear: the address                               |
//! | 12     | 1    | apply, clear: the prefix length                         |
//! | 13     | 1    | apply, clear: 1 with a gateway, else 0                  |
//! | 14     | 2    | apply: the MTU, or 0 for none; set MTU: the MTU         |
//! | 16     | 4    | apply, clear: the gateway, if any                       |
//! | 20     | 8    | apply: absolute `CLOCK_BOOTTIME` expiry, nanoseconds     |
//! | 20     | 4    | clear: the route metric the route was installed with    |
//!
//! A response is [`RESPONSE_LEN`] bytes:
//!
//! | Offset | Size | Field                                                   |
//! | ------ | ---- | ------------------------------------------------------- |
//! | 0      | 1    | version, [`VERSION`]                                    |
//! | 1      | 1    | kind: `0x81` result                                     |
//! | 2      | 1    | outcome: 1 done, 2 unchanged, 3 partial, 4 refused      |
//! | 3      | 1    | zero                                                    |
//! | 4      | 4    | unchanged, partial: the `errno`, nonzero                |
//!
//! *Unchanged* means the interface is as it was, *partial* that part of the
//! change may remain (see [`crate::netlink::ConfigError`]), and *refused* that
//! the request is outside the helper's policy, so nothing was tried.

#[cfg(target_os = "linux")]
pub mod helper;
mod protocol;
#[cfg(target_os = "linux")]
pub mod remote;

pub use protocol::{
    DecodeError, HELLO_LEN, Hello, Outcome, Policy, REQUEST_LEN, RESPONSE_LEN, Refusal, Request,
    VERSION,
};

#[cfg(test)]
mod tests;
