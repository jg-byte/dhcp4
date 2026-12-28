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

use std::net::Ipv4Addr;
use std::num::{NonZeroI32, NonZeroU32};

use crate::lease::{
    Ipv4Cidr, LeaseDeadline, Mtu, PrefixLen, UnicastIpv4, assignment_conflicts_with_cidrs,
};
use crate::netlink::{IfIndex, Ipv4Assignment};
use crate::wire::UnicastMac;

/// The protocol version this build speaks.
pub const VERSION: u8 = 2;
/// The size of the helper's greeting.
pub const HELLO_LEN: usize = 12;
/// The size of every request.
pub const REQUEST_LEN: usize = 28;
/// The size of every response.
pub const RESPONSE_LEN: usize = 8;

const KIND_HELLO: u8 = 0x80;
const KIND_RESULT: u8 = 0x81;

/// What `dhcp4net` changes: sent first, so that `dhcp4c` can check it
/// reached the helper for its own interface and metric.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hello {
    /// Interface the helper changes.
    pub ifindex: IfIndex,
    /// Metric of the default route it installs.
    pub metric: NonZeroU32,
}

/// A change `dhcp4c` asks for. Each names no interface: the helper changes
/// only its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Bring the interface up.
    LinkUp,
    /// Set the interface's hardware address.
    SetMac(UnicastMac),
    /// Remove whatever carries this client's marks with the helper's metric.
    Purge,
    /// Install an address, its default route with the helper's metric, and an MTU.
    Apply(Ipv4Assignment),
    /// Remove an address and its default route installed with `metric`.
    Clear {
        /// The address to remove.
        ip: UnicastIpv4,
        /// Its prefix length.
        prefix: PrefixLen,
        /// Gateway of the default route to remove, if there is one.
        gateway: Option<UnicastIpv4>,
        /// Metric of that route.
        metric: NonZeroU32,
    },
    /// Set the interface's MTU.
    SetMtu(Mtu),
}

/// What became of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The change was made.
    Done,
    /// The interface is as it was; the `errno` says why.
    Unchanged(NonZeroI32),
    /// Part of the change may remain; the `errno` says why.
    Partial(NonZeroI32),
    /// Outside the helper's policy: nothing was tried.
    Refused,
}

/// Why a message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The message is too short or too long.
    #[error("wrong size")]
    Size,
    /// The message has another protocol version.
    #[error("unsupported version")]
    Version,
    /// The message kind is not one the protocol has.
    #[error("unknown kind")]
    Kind,
    /// A field that this kind of message does not use is set.
    #[error("a field it does not use is not zero")]
    Unused,
    /// The named field has an invalid value.
    #[error("invalid {0}")]
    Field(&'static str),
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    let mut word = [0; 4];
    word.copy_from_slice(&bytes[at..at + 4]);
    u32::from_be_bytes(word)
}

fn ip_at(bytes: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::from_bits(u32_at(bytes, at))
}

/// Check the size and version of `bytes`, and that every byte outside `used`
/// (half-open ranges) is zero. The first two bytes are the header.
fn check(bytes: &[u8], len: usize, used: &[(usize, usize)]) -> Result<(), DecodeError> {
    if bytes.len() != len {
        return Err(DecodeError::Size);
    }
    if bytes[0] != VERSION {
        return Err(DecodeError::Version);
    }
    let unused = bytes
        .iter()
        .enumerate()
        .skip(2)
        .filter(|(at, _)| !used.iter().any(|&(from, to)| (from..to).contains(at)));
    if unused.into_iter().any(|(_, &b)| b != 0) {
        return Err(DecodeError::Unused);
    }
    Ok(())
}

impl Hello {
    /// The greeting as sent on the socket.
    #[must_use]
    pub fn encode(&self) -> [u8; HELLO_LEN] {
        let mut out = [0; HELLO_LEN];
        out[0] = VERSION;
        out[1] = KIND_HELLO;
        out[4..8].copy_from_slice(&self.ifindex.get().to_be_bytes());
        out[8..12].copy_from_slice(&self.metric.get().to_be_bytes());
        out
    }

    /// # Errors
    ///
    /// Any [`DecodeError`].
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        check(bytes, HELLO_LEN, &[(4, 12)])?;
        if bytes[1] != KIND_HELLO {
            return Err(DecodeError::Kind);
        }
        Ok(Self {
            ifindex: IfIndex::new(u32_at(bytes, 4)).ok_or(DecodeError::Field("interface index"))?,
            metric: NonZeroU32::new(u32_at(bytes, 8)).ok_or(DecodeError::Field("metric"))?,
        })
    }
}

const LINK_UP: u8 = 1;
const SET_MAC: u8 = 2;
const PURGE: u8 = 3;
const APPLY: u8 = 4;
const CLEAR: u8 = 5;
const SET_MTU: u8 = 6;

/// The fields `Apply` and `Clear` share: the address, prefix length, the
/// gateway flag and the gateway.
const ADDRESS_FIELDS: [(usize, usize); 2] = [(8, 14), (16, 20)];

impl Request {
    /// The request as sent on the socket.
    #[must_use]
    pub fn encode(&self) -> [u8; REQUEST_LEN] {
        let mut out = [0; REQUEST_LEN];
        out[0] = VERSION;
        let mut address = |ip: UnicastIpv4, prefix: PrefixLen, gateway: Option<UnicastIpv4>| {
            out[8..12].copy_from_slice(&ip.get().octets());
            out[12] = prefix.get();
            if let Some(gw) = gateway {
                out[13] = 1;
                out[16..20].copy_from_slice(&gw.get().octets());
            }
        };
        let kind = match *self {
            Self::LinkUp => LINK_UP,
            Self::SetMac(mac) => {
                out[2..8].copy_from_slice(&mac.get());
                SET_MAC
            }
            Self::Purge => PURGE,
            Self::Apply(Ipv4Assignment {
                ip,
                prefix,
                gateway,
                mtu,
                expires_at,
            }) => {
                address(ip, prefix, gateway);
                out[20..28].copy_from_slice(&expires_at.nanos().to_be_bytes());
                out[14..16].copy_from_slice(&mtu.map_or(0, Mtu::get).to_be_bytes());
                APPLY
            }
            Self::Clear {
                ip,
                prefix,
                gateway,
                metric,
            } => {
                address(ip, prefix, gateway);
                out[20..24].copy_from_slice(&metric.get().to_be_bytes());
                CLEAR
            }
            Self::SetMtu(mtu) => {
                out[14..16].copy_from_slice(&mtu.get().to_be_bytes());
                SET_MTU
            }
        };
        out[1] = kind;
        out
    }

    /// # Errors
    ///
    /// Any [`DecodeError`].
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let kind = *bytes.get(1).ok_or(DecodeError::Size)?;
        let used: &[(usize, usize)] = match kind {
            LINK_UP | PURGE => &[],
            SET_MAC => &[(2, 8)],
            APPLY => &[ADDRESS_FIELDS[0], ADDRESS_FIELDS[1], (14, 16), (20, 28)],
            CLEAR => &[ADDRESS_FIELDS[0], ADDRESS_FIELDS[1], (20, 24)],
            SET_MTU => &[(14, 16)],
            _ => {
                check(bytes, REQUEST_LEN, &[])?;
                return Err(DecodeError::Kind);
            }
        };
        check(bytes, REQUEST_LEN, used)?;
        let mtu = u16::from_be_bytes([bytes[14], bytes[15]]);
        let address = || {
            let ip = UnicastIpv4::new(ip_at(bytes, 8)).ok_or(DecodeError::Field("address"))?;
            let prefix = PrefixLen::new(bytes[12]).ok_or(DecodeError::Field("prefix length"))?;
            let gateway = match bytes[13] {
                0 if u32_at(bytes, 16) == 0 => None,
                1 => Some(UnicastIpv4::new(ip_at(bytes, 16)).ok_or(DecodeError::Field("gateway"))?),
                _ => return Err(DecodeError::Field("gateway")),
            };
            Ok((ip, prefix, gateway))
        };
        Ok(match kind {
            LINK_UP => Self::LinkUp,
            SET_MAC => {
                let mut mac = [0; 6];
                mac.copy_from_slice(&bytes[2..8]);
                Self::SetMac(UnicastMac::new(mac).ok_or(DecodeError::Field("MAC address"))?)
            }
            PURGE => Self::Purge,
            APPLY => {
                let (ip, prefix, gateway) = address()?;
                let mtu = match mtu {
                    0 => None,
                    m => Some(Mtu::new(m).ok_or(DecodeError::Field("MTU"))?),
                };
                let mut ns = [0; 8];
                ns.copy_from_slice(&bytes[20..28]);
                let expires_at = LeaseDeadline::from_boot_time(std::time::Duration::from_nanos(
                    u64::from_be_bytes(ns),
                ))
                .ok_or(DecodeError::Field("lease expiry"))?;
                Self::Apply(Ipv4Assignment {
                    ip,
                    prefix,
                    gateway,
                    mtu,
                    expires_at,
                })
            }
            CLEAR => {
                let (ip, prefix, gateway) = address()?;
                Self::Clear {
                    ip,
                    prefix,
                    gateway,
                    metric: NonZeroU32::new(u32_at(bytes, 20))
                        .ok_or(DecodeError::Field("metric"))?,
                }
            }
            _ => Self::SetMtu(Mtu::new(mtu).ok_or(DecodeError::Field("MTU"))?),
        })
    }
}

const DONE: u8 = 1;
const UNCHANGED: u8 = 2;
const PARTIAL: u8 = 3;
const REFUSED: u8 = 4;

impl Outcome {
    /// The outcome as sent on the socket.
    #[must_use]
    pub fn encode(&self) -> [u8; RESPONSE_LEN] {
        let mut out = [0; RESPONSE_LEN];
        out[0] = VERSION;
        out[1] = KIND_RESULT;
        let (outcome, errno) = match *self {
            Self::Done => (DONE, 0),
            Self::Unchanged(errno) => (UNCHANGED, errno.get()),
            Self::Partial(errno) => (PARTIAL, errno.get()),
            Self::Refused => (REFUSED, 0),
        };
        out[2] = outcome;
        out[4..8].copy_from_slice(&errno.to_be_bytes());
        out
    }

    /// # Errors
    ///
    /// Any [`DecodeError`].
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let outcome = *bytes.get(2).ok_or(DecodeError::Size)?;
        let used: &[(usize, usize)] = match outcome {
            UNCHANGED | PARTIAL => &[(2, 3), (4, 8)],
            _ => &[(2, 3)],
        };
        check(bytes, RESPONSE_LEN, used)?;
        if bytes[1] != KIND_RESULT {
            return Err(DecodeError::Kind);
        }
        let errno =
            || NonZeroI32::new(u32_at(bytes, 4).cast_signed()).ok_or(DecodeError::Field("errno"));
        Ok(match outcome {
            DONE => Self::Done,
            UNCHANGED => Self::Unchanged(errno()?),
            PARTIAL => Self::Partial(errno()?),
            REFUSED => Self::Refused,
            _ => return Err(DecodeError::Field("outcome")),
        })
    }
}

/// What `dhcp4net` may change, from its own copy of `dhcp4c`'s settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Allow DHCP-driven WAN MTU changes only when enabled locally.
    pub accept_mtu: bool,
    /// Refuse to install an address without a default gateway when routes are enabled.
    pub require_gateway: bool,
    /// Forbid installing a default route, including on renewal.
    pub no_default_route: bool,
    /// The route metric every installed route gets.
    pub metric: NonZeroU32,
    /// The only hardware address it sets, if any.
    pub mac: Option<UnicastMac>,
    /// Networks no installed address or gateway may touch.
    pub deny_cidrs: Vec<Ipv4Cidr>,
}

/// Why [`Policy::check`] refused a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The MTU may not be changed, or not to this value.
    #[error("MTU changes disabled or outside the WAN range")]
    Mtu,
    /// The hardware address is not the configured one.
    #[error("a hardware address other than the configured one")]
    Mac,
    /// The address or gateway is unusable or in a denied network.
    #[error("invalid WAN assignment or overlap with a denied network")]
    Denied,
}

impl Policy {
    /// Whether the helper may carry out `request`. The interface and the
    /// metric of installed routes are the helper's own, whatever is asked.
    ///
    /// Removing is allowed with any metric, so that a route installed under an
    /// earlier setting can be cleaned up: a removal touches only what carries
    /// this client's marks on this interface. MTU changes including rollback
    /// must obey the same WAN bounds.
    ///
    /// # Errors
    ///
    /// The [`Refusal`].
    pub fn check(&self, request: &Request) -> Result<(), Refusal> {
        match *request {
            Request::SetMac(mac) if self.mac != Some(mac) => Err(Refusal::Mac),
            Request::Apply(Ipv4Assignment {
                gateway: Some(_), ..
            }) if self.no_default_route => Err(Refusal::Denied),
            Request::Apply(Ipv4Assignment { gateway: None, .. })
                if self.require_gateway && !self.no_default_route =>
            {
                Err(Refusal::Denied)
            }
            Request::Apply(Ipv4Assignment {
                ip,
                prefix,
                gateway,
                ..
            }) if assignment_conflicts_with_cidrs(ip, prefix, gateway, &self.deny_cidrs) => {
                Err(Refusal::Denied)
            }
            Request::Apply(Ipv4Assignment { mtu: Some(mtu), .. }) | Request::SetMtu(mtu)
                if !self.accept_mtu || !mtu.is_wan_safe() =>
            {
                Err(Refusal::Mtu)
            }
            _ => Ok(()),
        }
    }
}

#[cfg(target_os = "linux")]
pub mod helper;
#[cfg(target_os = "linux")]
pub mod remote;

#[cfg(test)]
mod tests;
