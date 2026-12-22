// SPDX-License-Identifier: GPL-3.0-only

//! Linux `rtnetlink` message builders and sender.
//!
//! Configures IPv4 addresses (`RTM_NEWADDR`/`RTM_DELADDR`) and default routes
//! (`RTM_NEWROUTE`/`RTM_DELROUTE`) directly over `AF_NETLINK`, without
//! running other programs.

use std::net::Ipv4Addr;
use std::num::NonZeroU32;

use zerocopy::byteorder::native_endian::{I32, U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::lease::{LeaseDeadline, PrefixLen, UnicastIpv4};
use crate::wire::{Mtu, UnicastMac};

/// A complete IPv4 assignment. Both netlink and the helper require an expiry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Assignment {
    /// The address to set.
    pub ip: UnicastIpv4,
    /// Its prefix length.
    pub prefix: PrefixLen,
    /// Gateway for the default route, if there is one.
    pub gateway: Option<UnicastIpv4>,
    /// MTU to set, if any.
    pub mtu: Option<Mtu>,
    /// When the kernel should drop the address.
    pub expires_at: LeaseDeadline,
}

const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
/// The dumped table changed while the kernel dumped it: dump again.
const NLM_F_DUMP_INTR: u16 = 0x0010;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_DUMP: u16 = 0x0300;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_EXT_MASK: u16 = 29;
/// Leave interface statistics out of link replies.
const RTEXT_FILTER_SKIP_STATS: u32 = 1 << 3;
/// Attribute type bits; the top two are the nested and byte-order flags.
const NLA_TYPE_MASK: u16 = !(3 << 14);
const ETH_ALEN: usize = 6;
const IFF_UP: u32 = 1;
const IFF_LOWER_UP: u32 = 1 << 16;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_CACHEINFO: u16 = 6;
const IFA_PROTO: u16 = 11;
/// Marks addresses this client installs. Linux has no DHCP value for
/// addresses (only kernel ones, 1 to 3), so this reuses `RTPROT_DHCP`'s.
pub const IFAPROT_DHCP: u8 = 16;

const RT_TABLE_MAIN: u8 = 254;
/// Marks routes this client installs, so deletes never match an administrator's.
const RTPROT_DHCP: u8 = 16;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RTN_UNICAST: u8 = 1;
const RTNH_F_ONLINK: u32 = 4;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;

/// The client's default route metric unless configured: an administrator's
/// default route with a lower metric is preferred to it.
pub const DEFAULT_ROUTE_METRIC: NonZeroU32 = NonZeroU32::new(1024).unwrap();

const NLMSG_HDR_LEN: usize = 16;
const NLMSG_ALIGN: usize = 4;
const RTA_HDR_LEN: usize = 4;
const NLMSG_ERROR_MIN_LEN: usize = 20;
const MAX_IPV4_PREFIX: u8 = 32;
/// Most entries a dump may report for one interface.
pub const MAX_DUMP_ENTRIES: usize = 4096;
/// Most messages of any kind one dump may hold.
pub const MAX_DUMP_MESSAGES: usize = 4 * MAX_DUMP_ENTRIES;

/// Error returned when an interface index is 0 or exceeds `i32::MAX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidIfIndex;

impl core::fmt::Display for InvalidIfIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("interface index must be in 1..=2147483647")
    }
}

impl std::error::Error for InvalidIfIndex {}

/// Validated kernel network interface index (`1..=i32::MAX`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IfIndex(u32);

impl IfIndex {
    /// Accept an index from 1 to `i32::MAX`.
    #[must_use]
    pub const fn new(v: u32) -> Option<Self> {
        if v >= 1 && v <= i32::MAX as u32 {
            Some(Self(v))
        } else {
            None
        }
    }

    /// The index as the kernel's unsigned type.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The index as the kernel's signed type.
    #[must_use]
    #[expect(clippy::cast_possible_wrap)]
    pub const fn as_i32(self) -> i32 {
        self.0 as i32
    }
}

impl core::fmt::Display for IfIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::str::FromStr for IfIndex {
    type Err = InvalidIfIndex;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let v: u32 = s.parse().map_err(|_| InvalidIfIndex)?;
        Self::new(v).ok_or(InvalidIfIndex)
    }
}

impl TryFrom<u32> for IfIndex {
    type Error = InvalidIfIndex;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value).ok_or(InvalidIfIndex)
    }
}

impl From<IfIndex> for u32 {
    fn from(idx: IfIndex) -> Self {
        idx.0
    }
}

/// Maximum Linux network interface name length (`IFNAMSIZ - 1`).
pub const MAX_IFACE_NAME_LEN: usize = 15;

/// Error returned when parsing an invalid Linux network interface name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidIfaceName;

impl core::fmt::Display for InvalidIfaceName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid network interface name")
    }
}

impl std::error::Error for InvalidIfaceName {}

#[must_use]
pub(crate) fn is_valid_iface_name_bytes(b: &[u8]) -> bool {
    if b.is_empty() || b.len() > MAX_IFACE_NAME_LEN || b == b"." {
        return false;
    }
    let mut prev_dot = false;
    for &c in b {
        if c == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
        } else {
            if !(c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
                return false;
            }
            prev_dot = false;
        }
    }
    true
}

/// Validate a Linux network interface name used for socket binding and
/// `<lease_dir>/<iface>.leases` persistence (prevents path traversal and non-ASCII UTF-8).
#[must_use]
pub fn is_valid_iface_name(name: &str) -> bool {
    is_valid_iface_name_bytes(name.as_bytes())
}

/// Linux interface name accepted by [`is_valid_iface_name`], stored inline.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IfaceName {
    len: u8,
    bytes: [u8; MAX_IFACE_NAME_LEN],
}

impl IfaceName {
    /// Accept a valid interface name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let raw = s.as_bytes();
        if !is_valid_iface_name_bytes(raw) {
            return None;
        }
        let len = u8::try_from(raw.len()).ok()?;
        let mut bytes = [0u8; MAX_IFACE_NAME_LEN];
        bytes[..raw.len()].copy_from_slice(raw);
        Some(Self { len, bytes })
    }

    /// The name as bytes, without a terminating NUL.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

impl core::fmt::Debug for IfaceName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("IfaceName").field(&self.as_str()).finish()
    }
}

impl core::fmt::Display for IfaceName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AsRef<str> for IfaceName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for IfaceName {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl std::str::FromStr for IfaceName {
    type Err = InvalidIfaceName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or(InvalidIfaceName)
    }
}

impl TryFrom<&str> for IfaceName {
    type Error = InvalidIfaceName;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl TryFrom<String> for IfaceName {
    type Error = InvalidIfaceName;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct NlMsgHdr {
    len: U32,
    msg_type: U16,
    flags: U16,
    seq: U32,
    pid: U32,
}
const _: () = {
    assert!(size_of::<NlMsgHdr>() == NLMSG_HDR_LEN);
};

#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct IfInfoMsg {
    family: u8,
    pad: u8,
    dev_type: U16,
    index: I32,
    flags: U32,
    change: U32,
}
const _: () = {
    assert!(size_of::<IfInfoMsg>() == 16);
};

#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct IfAddrMsg {
    family: u8,
    prefix_len: u8,
    flags: u8,
    scope: u8,
    index: U32,
}
const _: () = {
    assert!(size_of::<IfAddrMsg>() == 8);
};

#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct RtMsg {
    family: u8,
    dst_len: u8,
    src_len: u8,
    tos: u8,
    table: u8,
    protocol: u8,
    scope: u8,
    kind: u8,
    flags: U32,
}
const _: () = {
    assert!(size_of::<RtMsg>() == 12);
};

#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct RtAttrHdr {
    len: U16,
    kind: U16,
}
const _: () = {
    assert!(size_of::<RtAttrHdr>() == RTA_HDR_LEN);
};

#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct NlMsgError {
    hdr: NlMsgHdr,
    error: I32,
}
const _: () = {
    assert!(size_of::<NlMsgError>() == NLMSG_ERROR_MIN_LEN);
};

fn push_rta(buf: &mut Vec<u8>, rta_type: u16, data: &[u8]) {
    let Ok(rta_len) = u16::try_from(RTA_HDR_LEN + data.len()) else {
        return;
    };
    let hdr = RtAttrHdr {
        len: U16::new(rta_len),
        kind: U16::new(rta_type),
    };
    buf.extend_from_slice(hdr.as_bytes());
    buf.extend_from_slice(data);
    while !buf.len().is_multiple_of(NLMSG_ALIGN) {
        buf.push(0);
    }
}

fn finish_nlmsg(buf: &mut [u8], msg_type: u16, flags: u16, seq: u32) {
    let Ok(len) = u32::try_from(buf.len()) else {
        return;
    };
    let Ok((hdr, _)) = NlMsgHdr::mut_from_prefix(buf) else {
        return;
    };
    *hdr = NlMsgHdr {
        len: U32::new(len),
        msg_type: U16::new(msg_type),
        flags: U16::new(flags),
        seq: U32::new(seq),
        pid: U32::ZERO,
    };
}

/// The first netlink message in `datagram`, which must hold all of it, and
/// what follows its alignment padding.
fn split_message(datagram: &[u8]) -> Option<(&NlMsgHdr, &[u8], &[u8])> {
    let (hdr, _) = NlMsgHdr::ref_from_prefix(datagram).ok()?;
    let len = usize::try_from(hdr.len.get()).ok()?;
    if len < NLMSG_HDR_LEN || len > datagram.len() {
        return None;
    }
    let next = len.next_multiple_of(NLMSG_ALIGN).min(datagram.len());
    Some((hdr, &datagram[..len], &datagram[next..]))
}

/// The one netlink message `datagram` holds, which must answer `seq`.
fn single_message(datagram: &[u8], seq: u32) -> Option<(&NlMsgHdr, &[u8])> {
    match split_message(datagram)? {
        (hdr, msg, []) if hdr.seq.get() == seq => Some((hdr, msg)),
        _ => None,
    }
}

/// The `errno` a kernel status reports: it sends a negated one. A positive
/// status is malformed, so it reads as -1.
const fn kernel_errno(status: i32) -> i32 {
    if status < 0 {
        status.saturating_neg()
    } else {
        -1
    }
}

/// The status in an `NLMSG_ERROR` or `NLMSG_DONE` message: 0 or an `errno`.
fn message_status(msg: &[u8]) -> Result<(), i32> {
    let (status, _) = I32::read_from_prefix(msg.get(NLMSG_HDR_LEN..).ok_or(-1)?).map_err(|_| -1)?;
    match status.get() {
        0 => Ok(()),
        status => Err(kernel_errno(status)),
    }
}

/// The status in an `NLMSG_ERROR` message answering the request of
/// `request_type` with `seq`, whose header it must echo.
fn error_status(msg: &[u8], request_type: u16, seq: u32) -> Result<(), i32> {
    let echoed = msg
        .get(NLMSG_ERROR_MIN_LEN..)
        .and_then(|echoed| NlMsgHdr::ref_from_prefix(echoed).ok())
        .map(|(echoed, _)| echoed)
        .ok_or(-1)?;
    if echoed.msg_type.get() != request_type || echoed.seq.get() != seq {
        return Err(-1);
    }
    message_status(msg)
}

/// The attributes in `attrs` as `(type, payload)`, the type without its
/// nested and byte-order flags. An attribute that does not fit ends the
/// iteration with `Err`; each step consumes a header at least, so it ends.
fn attributes(mut attrs: &[u8]) -> impl Iterator<Item = Result<(u16, &[u8]), ()>> {
    std::iter::from_fn(move || {
        if attrs.is_empty() {
            return None;
        }
        let framed = RtAttrHdr::ref_from_prefix(attrs)
            .ok()
            .map(|(attr, _)| (attr.kind.get() & NLA_TYPE_MASK, usize::from(attr.len.get())))
            .filter(|&(_, len)| (RTA_HDR_LEN..=attrs.len()).contains(&len));
        let Some((kind, len)) = framed else {
            attrs = &[];
            return Some(Err(()));
        };
        let payload = &attrs[RTA_HDR_LEN..len];
        attrs = &attrs[len.next_multiple_of(NLMSG_ALIGN).min(attrs.len())..];
        Some(Ok((kind, payload)))
    })
}

/// Store an attribute's value, refusing a second one: which of two counts
/// would be ambiguous.
fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), ()> {
    if slot.is_some() {
        return Err(());
    }
    *slot = Some(value);
    Ok(())
}

/// Build an `RTM_NEWLINK` message setting `IFF_UP` on `ifindex`.
/// Returns `None` if `ifindex` is 0 or exceeds `i32::MAX`.
#[must_use]
pub fn build_link_up_msg(ifindex: u32, seq: u32) -> Option<Vec<u8>> {
    build_link_state_msg(ifindex, true, seq)
}

fn build_link_state_msg(ifindex: u32, up: bool, seq: u32) -> Option<Vec<u8>> {
    if ifindex == 0 {
        return None;
    }
    let idx = i32::try_from(ifindex).ok()?;
    let ifinfo = IfInfoMsg {
        family: AF_UNSPEC,
        pad: 0,
        dev_type: U16::ZERO,
        index: I32::new(idx),
        flags: U32::new(if up { IFF_UP } else { 0 }),
        change: U32::new(IFF_UP),
    };
    let mut buf = Vec::with_capacity(NLMSG_HDR_LEN + size_of::<IfInfoMsg>());
    buf.extend_from_slice(&[0u8; NLMSG_HDR_LEN]);
    buf.extend_from_slice(ifinfo.as_bytes());
    finish_nlmsg(&mut buf, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    Some(buf)
}

/// Build an `RTM_NEWLINK` message setting `IFLA_MTU` on `ifindex`.
/// Returns `None` if `ifindex` is 0 or exceeds `i32::MAX`.
#[must_use]
pub fn build_mtu_msg(ifindex: u32, mtu: Mtu, seq: u32) -> Option<Vec<u8>> {
    build_link_attr_msg(
        ifindex,
        IFLA_MTU,
        U32::new(u32::from(mtu.get())).as_bytes(),
        seq,
    )
}

/// Build an Ethernet address change without altering any interface flags.
#[must_use]
pub fn build_mac_msg(ifindex: u32, mac: UnicastMac, seq: u32) -> Option<Vec<u8>> {
    build_link_attr_msg(ifindex, IFLA_ADDRESS, &mac.get(), seq)
}

fn build_link_attr_msg(ifindex: u32, kind: u16, data: &[u8], seq: u32) -> Option<Vec<u8>> {
    if ifindex == 0 {
        return None;
    }
    let idx = i32::try_from(ifindex).ok()?;
    let ifinfo = IfInfoMsg {
        family: AF_UNSPEC,
        pad: 0,
        dev_type: U16::ZERO,
        index: I32::new(idx),
        flags: U32::ZERO,
        change: U32::ZERO,
    };
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&[0u8; NLMSG_HDR_LEN]);
    buf.extend_from_slice(ifinfo.as_bytes());
    push_rta(&mut buf, kind, data);
    finish_nlmsg(&mut buf, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    Some(buf)
}

/// The interface a link request asks about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkQuery<'a> {
    /// The interface with this name.
    Name(&'a IfaceName),
    /// The interface with this index.
    Index(IfIndex),
}

/// One interface, as the kernel reported it in a single reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkInfo {
    /// The interface's index.
    pub ifindex: IfIndex,
    /// The hardware address, if it is an Ethernet address.
    pub address: Option<[u8; ETH_ALEN]>,
    /// The interface's MTU, if reported.
    pub mtu: Option<u32>,
    /// `IFF_UP`: the interface is administratively up.
    pub up: bool,
    /// `IFF_LOWER_UP`: the interface is up and has carrier.
    pub carrier: bool,
}

/// Why a link request got no [`LinkInfo`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkReplyError {
    /// The kernel refused the request with this `errno`.
    Kernel(i32),
    /// The reply was truncated or malformed, answered another request, or
    /// described another interface.
    Unexpected,
}

/// Build an `RTM_GETLINK` request for the interface `query` names.
#[must_use]
pub fn build_get_link_msg(query: LinkQuery<'_>, seq: u32) -> Vec<u8> {
    let index = match query {
        LinkQuery::Name(_) => 0,
        LinkQuery::Index(ifindex) => ifindex.as_i32(),
    };
    let ifinfo = IfInfoMsg {
        family: AF_UNSPEC,
        pad: 0,
        dev_type: U16::ZERO,
        index: I32::new(index),
        flags: U32::ZERO,
        change: U32::ZERO,
    };
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&[0u8; NLMSG_HDR_LEN]);
    buf.extend_from_slice(ifinfo.as_bytes());
    if let LinkQuery::Name(name) = query {
        let mut nul_terminated = [0u8; MAX_IFACE_NAME_LEN + 1];
        nul_terminated[..name.as_bytes().len()].copy_from_slice(name.as_bytes());
        push_rta(
            &mut buf,
            IFLA_IFNAME,
            &nul_terminated[..=name.as_bytes().len()],
        );
    }
    push_rta(
        &mut buf,
        IFLA_EXT_MASK,
        U32::new(RTEXT_FILTER_SKIP_STATS).as_bytes(),
    );
    finish_nlmsg(&mut buf, RTM_GETLINK, NLM_F_REQUEST, seq);
    buf
}

/// Parse the reply to the [`build_get_link_msg`] request with `seq` for
/// `query`. The reply must describe exactly the interface `query` names.
pub fn parse_link_reply(
    reply: &[u8],
    seq: u32,
    query: LinkQuery<'_>,
) -> Result<LinkInfo, LinkReplyError> {
    use LinkReplyError::Unexpected;
    let (hdr, reply) = single_message(reply, seq).ok_or(Unexpected)?;
    match hdr.msg_type.get() {
        NLMSG_ERROR => {
            return match error_status(reply, RTM_GETLINK, seq) {
                Ok(()) | Err(-1) => Err(Unexpected),
                Err(code) => Err(LinkReplyError::Kernel(code)),
            };
        }
        RTM_NEWLINK => {}
        _ => return Err(Unexpected),
    }
    let (ifinfo, attrs) =
        IfInfoMsg::ref_from_prefix(&reply[NLMSG_HDR_LEN..]).map_err(|_| Unexpected)?;
    let ifindex = u32::try_from(ifinfo.index.get())
        .ok()
        .and_then(IfIndex::new)
        .ok_or(Unexpected)?;
    let (mut address, mut mtu, mut name) = (None, None, None);
    for attr in attributes(attrs) {
        let (kind, data) = attr.map_err(|()| Unexpected)?;
        let stored = match kind {
            // Only an Ethernet address is kept, but any is counted once.
            IFLA_ADDRESS => set_once(&mut address, <[u8; ETH_ALEN]>::try_from(data).ok()),
            IFLA_MTU => set_once(
                &mut mtu,
                U32::read_from_bytes(data).map_err(|_| Unexpected)?.get(),
            ),
            IFLA_IFNAME => set_once(
                &mut name,
                data.split(|&b| b == 0).next().unwrap_or_default(),
            ),
            _ => Ok(()),
        };
        stored.map_err(|()| Unexpected)?;
    }
    let info = LinkInfo {
        ifindex,
        address: address.flatten(),
        mtu,
        up: ifinfo.flags.get() & IFF_UP != 0,
        carrier: ifinfo.flags.get() & IFF_LOWER_UP != 0,
    };
    let matches = match query {
        LinkQuery::Name(want) => name == Some(want.as_bytes()),
        LinkQuery::Index(want) => ifindex == want,
    };
    if matches { Ok(info) } else { Err(Unexpected) }
}

/// Whether `gw` lies outside `ip/prefix` (requires `RTNH_F_ONLINK` on Linux).
#[must_use]
pub fn is_off_subnet(ip: Ipv4Addr, prefix: u8, gw: Ipv4Addr) -> bool {
    if prefix >= MAX_IPV4_PREFIX {
        return true;
    }
    let mask = u32::MAX
        .checked_shl(u32::from(MAX_IPV4_PREFIX - prefix))
        .unwrap_or(0);
    (u32::from(ip) & mask) != (u32::from(gw) & mask)
}

/// Only a marked address may be refreshed. The kernel matches the address
/// and prefix for a replacement and does not check its ownership mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressChange {
    /// Add an address that must not exist yet, with this lifetime in seconds.
    Add(NonZeroU32),
    /// Give an existing address this lifetime in seconds.
    Refresh(NonZeroU32),
    /// Remove an address.
    Delete,
}

/// Build an `RTM_NEWADDR` or `RTM_DELADDR` netlink message for `ifindex`.
///
/// An added address is marked [`IFAPROT_DHCP`], and fails with `EEXIST`
/// rather than take over the same address already there. Linux ignores the
/// mark when deleting: check ownership with [`parse_addr_dump`] first.
#[must_use]
pub fn build_addr_msg(
    change: AddressChange,
    ifindex: u32,
    ip: Ipv4Addr,
    prefix: u8,
    seq: u32,
) -> Vec<u8> {
    let ifaddr = IfAddrMsg {
        family: AF_INET,
        prefix_len: prefix,
        flags: 0,
        scope: RT_SCOPE_UNIVERSE,
        index: U32::new(ifindex),
    };
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&[0u8; NLMSG_HDR_LEN]);
    buf.extend_from_slice(ifaddr.as_bytes());
    push_rta(&mut buf, IFA_LOCAL, &ip.octets());
    push_rta(&mut buf, IFA_ADDRESS, &ip.octets());
    let (msg_type, flags) = match change {
        AddressChange::Add(seconds) | AddressChange::Refresh(seconds) => {
            push_rta(&mut buf, IFA_PROTO, &[IFAPROT_DHCP]);
            // struct ifa_cacheinfo: preferred, valid, then two kernel timestamps.
            let mut info = [0; 16];
            info[..4].copy_from_slice(&seconds.get().to_ne_bytes());
            info[4..8].copy_from_slice(&seconds.get().to_ne_bytes());
            push_rta(&mut buf, IFA_CACHEINFO, &info);
            let flags = if matches!(change, AddressChange::Add(_)) {
                NLM_F_CREATE | NLM_F_EXCL
            } else {
                NLM_F_REPLACE
            };
            (RTM_NEWADDR, flags)
        }
        AddressChange::Delete => (RTM_DELADDR, 0),
    };
    finish_nlmsg(&mut buf, msg_type, NLM_F_REQUEST | NLM_F_ACK | flags, seq);
    buf
}

/// Build an `RTM_NEWROUTE` or `RTM_DELROUTE` netlink message for the IPv4 default route.
/// Sets `RTNH_F_ONLINK` when `onlink` is true (required for `/32` ISP leases where
/// the gateway lies outside `ip/prefix`).
///
/// On add, name the leased address as the preferred source so Linux removes
/// the route on address expiry even if other addresses remain on the link.
/// Passing `None` for `source` deletes a route.
///
/// The route is marked `RTPROT_DHCP` and carries `metric`, and a delete
/// matches only that protocol and metric; without `gateway`, through any
/// gateway on `ifindex`. An add never replaces: the kernel installs it beside
/// any other default route, and fails with `EEXIST` only for an identical one.
#[must_use]
pub fn build_default_route_msg(
    source: Option<Ipv4Addr>,
    ifindex: u32,
    gateway: Option<Ipv4Addr>,
    onlink: bool,
    metric: NonZeroU32,
    seq: u32,
) -> Vec<u8> {
    let rtmsg = RtMsg {
        family: AF_INET,
        dst_len: 0, // default route 0.0.0.0/0
        src_len: 0,
        tos: 0,
        table: RT_TABLE_MAIN,
        protocol: RTPROT_DHCP,
        scope: RT_SCOPE_UNIVERSE,
        kind: RTN_UNICAST,
        flags: U32::new(if onlink { RTNH_F_ONLINK } else { 0 }),
    };
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&[0u8; NLMSG_HDR_LEN]);
    buf.extend_from_slice(rtmsg.as_bytes());
    if let Some(gw) = gateway {
        push_rta(&mut buf, RTA_GATEWAY, &gw.octets());
    }
    push_rta(&mut buf, RTA_OIF, U32::new(ifindex).as_bytes());
    push_rta(&mut buf, RTA_PRIORITY, U32::new(metric.get()).as_bytes());
    let (msg_type, flags) = if let Some(ip) = source {
        push_rta(&mut buf, RTA_PREFSRC, &ip.octets());
        (RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE)
    } else {
        (RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK)
    };
    finish_nlmsg(&mut buf, msg_type, flags, seq);
    buf
}

/// Build an `RTM_GETADDR` dump request for the IPv4 addresses on `ifindex`.
/// The kernel filters by interface only on a socket with strict checking,
/// so [`parse_addr_dump`] filters again.
#[must_use]
pub fn build_get_addr_msg(ifindex: IfIndex, seq: u32) -> Vec<u8> {
    let ifaddr = IfAddrMsg {
        family: AF_INET,
        prefix_len: 0,
        flags: 0,
        scope: 0,
        index: U32::new(ifindex.get()),
    };
    let mut buf = Vec::with_capacity(NLMSG_HDR_LEN + size_of::<IfAddrMsg>());
    buf.extend_from_slice(&[0u8; NLMSG_HDR_LEN]);
    buf.extend_from_slice(ifaddr.as_bytes());
    finish_nlmsg(&mut buf, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq);
    buf
}

/// One IPv4 address of an interface, as an address dump reported it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressInfo {
    /// The address.
    pub ip: Ipv4Addr,
    /// Its prefix length.
    pub prefix_len: u8,
    /// `IFA_PROTO`, or 0 when the kernel reported none.
    pub proto: u8,
}

impl AddressInfo {
    /// Whether this client installed the address: it carries [`IFAPROT_DHCP`].
    #[must_use]
    pub const fn is_owned(&self) -> bool {
        self.proto == IFAPROT_DHCP
    }
}

/// Why a change to an interface's configuration failed, and what it left.
#[derive(Debug)]
pub enum ConfigError {
    /// The interface is as it was before the change: nothing of it was
    /// carried out, or what was is undone, as read back.
    Unchanged(std::io::Error),
    /// Part of the change may remain: undoing it failed, or whether a step
    /// took effect could not be read back.
    Partial(std::io::Error),
}

impl ConfigError {
    /// Whether part of the change may remain.
    #[must_use]
    pub const fn is_partial(&self) -> bool {
        matches!(self, Self::Partial(_))
    }

    fn inner(&self) -> &std::io::Error {
        match self {
            Self::Unchanged(e) | Self::Partial(e) => e,
        }
    }
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unchanged(e) => write!(f, "{e}"),
            Self::Partial(e) => write!(f, "{e}, and the interface may be left partly changed"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.inner())
    }
}

impl From<ConfigError> for std::io::Error {
    /// Keeps the inner error's kind, and the [`ConfigError`] itself for
    /// [`left_partial`] to find.
    fn from(e: ConfigError) -> Self {
        Self::new(e.inner().kind(), e)
    }
}

/// Whether `e`, from a configuration change, may have left part of it.
#[must_use]
pub fn left_partial(e: &std::io::Error) -> bool {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<ConfigError>())
        .is_some_and(ConfigError::is_partial)
}

/// One interface's addresses, collected from an address dump.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressDump {
    /// The addresses found.
    pub addresses: Vec<AddressInfo>,
    /// The kernel's addresses changed during the dump, so `addresses` may be
    /// inconsistent: dump again.
    pub interrupted: bool,
    messages: usize,
}

/// One IPv4 default route in the main table through an interface, as a
/// route dump reported it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteInfo {
    /// Next hop, if the route has one.
    pub gateway: Option<Ipv4Addr>,
    /// Source address the route prefers (`RTA_PREFSRC`), if set.
    pub preferred_source: Option<Ipv4Addr>,
    /// `RTA_PRIORITY`, or 0 when the kernel reported none.
    pub metric: u32,
    /// What installed the route (`rtm_protocol`).
    pub protocol: u8,
}

impl RouteInfo {
    /// Whether this client installed the route with `metric`: it carries
    /// `RTPROT_DHCP` and that metric.
    #[must_use]
    pub const fn is_owned(&self, metric: NonZeroU32) -> bool {
        self.protocol == RTPROT_DHCP && self.metric == metric.get()
    }
}

/// One interface's default routes, collected from a route dump.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteDump {
    /// The routes found.
    pub routes: Vec<RouteInfo>,
    /// The kernel's routes changed during the dump: dump again.
    pub interrupted: bool,
    messages: usize,
}

/// Build an `RTM_GETROUTE` dump request for the `RTPROT_DHCP` routes through
/// `ifindex`, in every table: naming one would make Linux refuse the dump
/// while that table has no route yet. The kernel filters only on a socket
/// with strict checking, so [`parse_route_dump`] checks interface and table
/// itself, and callers the protocol.
#[must_use]
pub fn build_get_route_msg(ifindex: IfIndex, seq: u32) -> Vec<u8> {
    let rtmsg = RtMsg {
        family: AF_INET,
        dst_len: 0,
        src_len: 0,
        tos: 0,
        table: 0,
        protocol: RTPROT_DHCP,
        scope: 0,
        kind: 0,
        flags: U32::ZERO,
    };
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&[0u8; NLMSG_HDR_LEN]);
    buf.extend_from_slice(rtmsg.as_bytes());
    push_rta(&mut buf, RTA_OIF, U32::new(ifindex.get()).as_bytes());
    finish_nlmsg(&mut buf, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
    buf
}

/// Parse one datagram of the dump answering the request of `request_type`
/// with `seq`: each `entry_type` message goes through `entry`, whose results
/// are added to `entries`. Returns `Ok(true)` once the dump is done, or
/// `Err(errno)` as [`parse_ack`] does. Every message counts towards
/// [`MAX_DUMP_MESSAGES`], and an interrupted mark on any of them is kept.
fn parse_dump<T>(
    datagram: &[u8],
    (request_type, seq): (u16, u32),
    entry_type: u16,
    entries: &mut Vec<T>,
    interrupted: &mut bool,
    messages: &mut usize,
    mut entry: impl FnMut(&[u8]) -> Result<Option<T>, i32>,
) -> Result<bool, i32> {
    let mut rest = datagram;
    while !rest.is_empty() {
        let (hdr, msg, next) = split_message(rest).ok_or(-1)?;
        *messages += 1;
        if hdr.seq.get() != seq || *messages > MAX_DUMP_MESSAGES {
            return Err(-1);
        }
        *interrupted |= hdr.flags.get() & NLM_F_DUMP_INTR != 0;
        match hdr.msg_type.get() {
            // A dump the kernel could not finish ends with its error here.
            NLMSG_DONE => return message_status(msg).map(|()| true),
            // A dump the kernel refused; an error message is never success.
            NLMSG_ERROR => {
                return Err(error_status(msg, request_type, seq).err().unwrap_or(-1));
            }
            kind if kind == entry_type => {
                if let Some(value) = entry(&msg[NLMSG_HDR_LEN..])? {
                    if entries.len() >= MAX_DUMP_ENTRIES {
                        return Err(-1);
                    }
                    entries.push(value);
                }
            }
            _ => return Err(-1),
        }
        rest = next;
    }
    Ok(false)
}

/// Parse one datagram of the reply to the [`build_get_addr_msg`] dump with
/// `seq`, adding `ifindex`'s addresses to `dump`. Returns `Ok(true)` once the
/// dump is done, or `Err(errno)` as [`parse_ack`] does.
pub fn parse_addr_dump(
    datagram: &[u8],
    seq: u32,
    ifindex: IfIndex,
    dump: &mut AddressDump,
) -> Result<bool, i32> {
    parse_dump(
        datagram,
        (RTM_GETADDR, seq),
        RTM_NEWADDR,
        &mut dump.addresses,
        &mut dump.interrupted,
        &mut dump.messages,
        |payload| parse_address(payload, ifindex),
    )
}

/// Parse one datagram of the reply to the [`build_get_route_msg`] dump with
/// `seq`, adding `ifindex`'s default routes in the main table to `dump`.
/// Returns `Ok(true)` once the dump is done, or `Err(errno)` as
/// [`parse_ack`] does.
pub fn parse_route_dump(
    datagram: &[u8],
    seq: u32,
    ifindex: IfIndex,
    dump: &mut RouteDump,
) -> Result<bool, i32> {
    parse_dump(
        datagram,
        (RTM_GETROUTE, seq),
        RTM_NEWROUTE,
        &mut dump.routes,
        &mut dump.interrupted,
        &mut dump.messages,
        |payload| parse_route(payload, ifindex),
    )
}

/// The IPv4 default route in the main table an `RTM_NEWROUTE` payload
/// describes, if it goes through `ifindex` alone.
fn parse_route(payload: &[u8], ifindex: IfIndex) -> Result<Option<RouteInfo>, i32> {
    let (rtmsg, attrs) = RtMsg::ref_from_prefix(payload).map_err(|_| -1)?;
    if rtmsg.family != AF_INET || rtmsg.dst_len != 0 {
        return Ok(None);
    }
    let mut preferred_source = None;
    let (mut table, mut oif, mut gateway, mut metric) = (None, None, None, None);
    let word = |data: &[u8]| U32::read_from_bytes(data).map(U32::get).map_err(|_| -1);
    for attr in attributes(attrs) {
        let (kind, data) = attr.map_err(|()| -1)?;
        let stored = match kind {
            RTA_TABLE => set_once(&mut table, word(data)?),
            RTA_OIF => set_once(&mut oif, word(data)?),
            RTA_GATEWAY => set_once(
                &mut gateway,
                Ipv4Addr::from(<[u8; 4]>::try_from(data).map_err(|_| -1)?),
            ),
            RTA_PREFSRC => set_once(
                &mut preferred_source,
                Ipv4Addr::from(<[u8; 4]>::try_from(data).map_err(|_| -1)?),
            ),
            RTA_PRIORITY => set_once(&mut metric, word(data)?),
            // Anything else, such as RTA_MULTIPATH, stays unread.
            _ => Ok(()),
        };
        stored.map_err(|()| -1)?;
    }
    let in_main = table.unwrap_or(u32::from(rtmsg.table)) == u32::from(RT_TABLE_MAIN);
    if !in_main || oif != Some(ifindex.get()) {
        return Ok(None);
    }
    Ok(Some(RouteInfo {
        gateway,
        preferred_source,
        metric: metric.unwrap_or(0),
        protocol: rtmsg.protocol,
    }))
}

/// The IPv4 address an `RTM_NEWADDR` payload describes, if it is on `ifindex`.
fn parse_address(payload: &[u8], ifindex: IfIndex) -> Result<Option<AddressInfo>, i32> {
    let (ifaddr, attrs) = IfAddrMsg::ref_from_prefix(payload).map_err(|_| -1)?;
    if ifaddr.family != AF_INET || ifaddr.index.get() != ifindex.get() {
        return Ok(None);
    }
    if ifaddr.prefix_len > MAX_IPV4_PREFIX {
        return Err(-1);
    }
    let (mut ip, mut proto) = (None, None);
    for attr in attributes(attrs) {
        let (kind, data) = attr.map_err(|()| -1)?;
        let stored = match kind {
            IFA_LOCAL => set_once(
                &mut ip,
                Ipv4Addr::from(<[u8; 4]>::try_from(data).map_err(|_| -1)?),
            ),
            IFA_PROTO => set_once(&mut proto, <[u8; 1]>::try_from(data).map_err(|_| -1)?[0]),
            // Anything else, such as IFA_CACHEINFO, stays unread.
            _ => Ok(()),
        };
        stored.map_err(|()| -1)?;
    }
    Ok(Some(AddressInfo {
        ip: ip.ok_or(-1)?,
        prefix_len: ifaddr.prefix_len,
        proto: proto.unwrap_or(0),
    }))
}

/// Parse the acknowledgement of the request of `request_type` with `seq`:
/// one `NLMSG_ERROR` message answering it and echoing its header. Returns
/// `Ok(())` if the kernel reported success, `Err(errno)` if it reported
/// failure, or `Err(-1)` for any other reply.
pub fn parse_ack(reply: &[u8], request_type: u16, seq: u32) -> Result<(), i32> {
    match single_message(reply, seq) {
        Some((hdr, msg)) if hdr.msg_type.get() == NLMSG_ERROR => {
            error_status(msg, request_type, seq)
        }
        _ => Err(-1),
    }
}

/// The type and sequence number of the request `msg` starts with.
#[must_use]
pub fn request_id(msg: &[u8]) -> Option<(u16, u32)> {
    NlMsgHdr::ref_from_prefix(msg)
        .ok()
        .map(|(hdr, _)| (hdr.msg_type.get(), hdr.seq.get()))
}

/// The sequence number of the first message in `datagram`, if it has a
/// header.
#[must_use]
pub fn first_seq(datagram: &[u8]) -> Option<u32> {
    NlMsgHdr::ref_from_prefix(datagram)
        .ok()
        .map(|(hdr, _)| hdr.seq.get())
}

/// Summary of carrier state transitions observed in `RTMGRP_LINK` events.
///
/// Tracks both the final observed state (`latest`) and whether carrier dropped
/// at any point in the batch (`saw_down`) so a rapid down->up bounce within one
/// `poll(2)` wakeup still triggers lease deconfig and re-acquisition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CarrierUpdate {
    /// Whether the link last had carrier. `None` if no event said.
    pub latest: Option<bool>,
    /// Whether carrier was lost at any point.
    pub saw_down: bool,
}

impl CarrierUpdate {
    /// Record one observed carrier state edge/level into this summary.
    pub const fn record(&mut self, up: bool) {
        if !up {
            self.saw_down = true;
        }
        self.latest = Some(up);
    }

    /// Combine two ordered summaries (`self` occurred before `newer`).
    #[must_use]
    pub const fn merge(self, newer: Self) -> Self {
        Self {
            latest: match newer.latest {
                Some(up) => Some(up),
                None => self.latest,
            },
            saw_down: self.saw_down || newer.saw_down,
        }
    }
}

/// Call `f` with the type and interface header of each `RTM_NEWLINK` and
/// `RTM_DELLINK` message in an `RTMGRP_LINK` datagram, stopping at the first
/// malformed one.
fn for_each_link_event(mut buf: &[u8], mut f: impl FnMut(u16, &IfInfoMsg)) {
    while !buf.is_empty() {
        let Ok((hdr, _)) = NlMsgHdr::ref_from_prefix(buf) else {
            break;
        };
        let Ok(msg_len) = usize::try_from(hdr.len.get()) else {
            break;
        };
        if msg_len < NLMSG_HDR_LEN || msg_len > buf.len() {
            break;
        }
        let payload = &buf[NLMSG_HDR_LEN..msg_len];
        let kind = hdr.msg_type.get();
        if (kind == RTM_NEWLINK || kind == RTM_DELLINK)
            && let Ok((ifinfo, _)) = IfInfoMsg::ref_from_prefix(payload)
        {
            f(kind, ifinfo);
        }
        let Some(aligned) = msg_len
            .checked_add(NLMSG_ALIGN - 1)
            .map(|v| v & !(NLMSG_ALIGN - 1))
        else {
            break;
        };
        if aligned >= buf.len() {
            break;
        }
        buf = &buf[aligned..];
    }
}

/// Parse one or more `rtnetlink` messages from an `RTMGRP_LINK` datagram
/// and return the carrier transitions reported for `target_ifindex`, if any.
#[must_use]
pub fn parse_link_carrier_event(buf: &[u8], target_ifindex: IfIndex) -> CarrierUpdate {
    let mut update = CarrierUpdate::default();
    let target = target_ifindex.as_i32();
    for_each_link_event(buf, |kind, ifinfo| {
        if ifinfo.index.get() == target {
            update.record(kind == RTM_NEWLINK && (ifinfo.flags.get() & IFF_LOWER_UP) != 0);
        }
    });
    update
}

/// Whether an `RTMGRP_LINK` datagram reports that `target_ifindex` was
/// removed (`RTM_DELLINK`). Its index may then name another interface later.
#[must_use]
pub fn parse_link_removed(buf: &[u8], target_ifindex: IfIndex) -> bool {
    let mut removed = false;
    let target = target_ifindex.as_i32();
    for_each_link_event(buf, |kind, ifinfo| {
        removed |= kind == RTM_DELLINK && ifinfo.index.get() == target;
    });
    removed
}

/// Linux sockets for changing and watching network interfaces.
#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
