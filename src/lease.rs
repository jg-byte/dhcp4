// SPDX-License-Identifier: GPL-3.0-only

//! Validation of leases and MTUs, and retransmission delays (RFC 2131 Section 4.1).

use std::net::Ipv4Addr;
use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;

pub use crate::wire::{InvalidMtu, Mtu, WAN_MAX_MTU, WAN_MIN_MTU};
use crate::wire::{OP_BOOTREPLY, Packet};

/// Minimum accepted lease duration (60 seconds).
pub const MIN_LEASE_SECS: u32 = 60;

/// Maximum accepted lease duration (7 days).
pub const MAX_LEASE_SECS: u32 = 7 * 86_400;

/// Both textual and programmatic pool settings must be in range.
/// An incoming DHCP lease can instead be capped at the maximum.
pub(crate) const CONFIGURED_LEASE_SECS: std::ops::RangeInclusive<u32> =
    MIN_LEASE_SECS..=MAX_LEASE_SECS;

/// Absolute expiry in the local `CLOCK_BOOTTIME` domain. Waiting for an ACK,
/// probing for conflicts, and crossing the helper socket all cost lease time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseDeadline(NonZeroU64);

impl LeaseDeadline {
    /// A deadline at `when`, measured since boot. `None` if zero or out of
    /// range.
    #[must_use]
    pub fn from_boot_time(when: Duration) -> Option<Self> {
        NonZeroU64::new(when.as_nanos().try_into().ok()?).map(Self)
    }

    /// The deadline in nanoseconds since boot.
    #[must_use]
    pub const fn nanos(self) -> u64 {
        self.0.get()
    }

    /// The deadline as time since boot.
    #[must_use]
    pub const fn boot_time(self) -> Duration {
        Duration::from_nanos(self.0.get())
    }

    /// An installed lease stays live until the exact deadline, including its
    /// last fractional second. Installation requires a whole second instead.
    pub(crate) fn is_live(self, now: Duration) -> bool {
        now < self.boot_time()
    }

    /// Time left at `now`, or zero once it has passed.
    #[must_use]
    pub fn remaining(self, now: Duration) -> Duration {
        self.boot_time().saturating_sub(now)
    }

    /// Linux accepts whole seconds. Round down and never send INFINITY_LIFE_TIME.
    #[must_use]
    pub fn lifetime(self, now: Duration) -> Option<NonZeroU32> {
        let remaining = self.remaining(now);
        if remaining > Duration::from_secs(u64::from(MAX_LEASE_SECS)) {
            return None;
        }
        NonZeroU32::new(remaining.as_secs().try_into().ok()?)
    }
}

/// Error returned when [`is_usable_unicast_ipv4`] does not accept an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidUnicastIpv4;

impl core::fmt::Display for InvalidUnicastIpv4 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("address is not a usable unicast IPv4 address")
    }
}

impl std::error::Error for InvalidUnicastIpv4 {}

/// IPv4 address accepted by [`is_usable_unicast_ipv4`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UnicastIpv4(Ipv4Addr);

impl UnicastIpv4 {
    /// Accept `ip` if a host can use it. `None` for reserved, multicast and
    /// broadcast addresses.
    #[must_use]
    pub fn new(ip: Ipv4Addr) -> Option<Self> {
        is_usable_unicast_ipv4(ip).then_some(Self(ip))
    }

    /// The address.
    #[must_use]
    pub const fn get(self) -> Ipv4Addr {
        self.0
    }
}

impl TryFrom<Ipv4Addr> for UnicastIpv4 {
    type Error = InvalidUnicastIpv4;

    fn try_from(value: Ipv4Addr) -> Result<Self, Self::Error> {
        Self::new(value).ok_or(InvalidUnicastIpv4)
    }
}

impl std::str::FromStr for UnicastIpv4 {
    type Err = InvalidUnicastIpv4;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let ip: Ipv4Addr = s.parse().map_err(|_| InvalidUnicastIpv4)?;
        Self::new(ip).ok_or(InvalidUnicastIpv4)
    }
}

impl From<UnicastIpv4> for Ipv4Addr {
    fn from(ip: UnicastIpv4) -> Self {
        ip.0
    }
}

impl core::fmt::Display for UnicastIpv4 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

/// Error returned when an IPv4 prefix length is outside `8..=32` or unparseable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidPrefixLen;

impl core::fmt::Display for InvalidPrefixLen {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IPv4 prefix length must be in 8..=32")
    }
}

impl std::error::Error for InvalidPrefixLen {}

/// Validated IPv4 subnet prefix length (`8..=32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrefixLen(u8);

impl PrefixLen {
    /// A prefix that covers a single address, `/32`.
    pub const HOST: Self = Self(32);

    /// Accept a prefix length from 8 to 32.
    #[must_use]
    pub const fn new(v: u8) -> Option<Self> {
        if v >= 8 && v <= 32 {
            Some(Self(v))
        } else {
            None
        }
    }

    /// The prefix length of a contiguous subnet mask, if it is from 8 to 32.
    #[must_use]
    pub fn from_mask(mask: Ipv4Addr) -> Option<Self> {
        mask_to_prefix(mask).and_then(Self::new)
    }

    /// The subnet mask for this prefix length.
    #[must_use]
    pub const fn to_mask(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(u32::MAX << (32 - self.0))
    }

    /// The prefix length as a number.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for PrefixLen {
    type Error = InvalidPrefixLen;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::new(value).ok_or(InvalidPrefixLen)
    }
}

impl std::str::FromStr for PrefixLen {
    type Err = InvalidPrefixLen;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let v: u8 = s.parse().map_err(|_| InvalidPrefixLen)?;
        Self::new(v).ok_or(InvalidPrefixLen)
    }
}

impl From<PrefixLen> for u8 {
    fn from(p: PrefixLen) -> Self {
        p.0
    }
}

/// Strictly ordered DHCPv4 lease timers (`0 < t1_secs() < t2_secs() < lease_secs()`).
///
/// Lease durations below [`MIN_LEASE_SECS`] are rejected; durations above
/// [`MAX_LEASE_SECS`] are clamped downward.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseTimers {
    lease: u32,
    t1: u32,
    t2: u32,
}

impl LeaseTimers {
    /// Timers for a lease of `raw_lease` seconds, using the server's T1 and T2
    /// where they are in order. `None` if the lease is too short.
    #[must_use]
    pub fn new(raw_lease: u32, hint_t1: Option<u32>, hint_t2: Option<u32>) -> Option<Self> {
        let (lease, t1, t2) = compute_timers(raw_lease, hint_t1, hint_t2)?;
        Some(Self { lease, t1, t2 })
    }

    /// Lease duration in seconds.
    #[must_use]
    pub const fn lease_secs(self) -> u32 {
        self.lease
    }

    /// Seconds until the client starts renewing.
    #[must_use]
    pub const fn t1_secs(self) -> u32 {
        self.t1
    }

    /// Seconds until the client asks any server to extend the lease.
    #[must_use]
    pub const fn t2_secs(self) -> u32 {
        self.t2
    }
}

/// Error returned when parsing an invalid IPv4 CIDR prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidCidr;

impl core::fmt::Display for InvalidCidr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid IPv4 CIDR (expected IP/PREFIX with 0..=32)")
    }
}

impl std::error::Error for InvalidCidr {}

/// Validated IPv4 CIDR prefix (`network & mask == network`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
}

impl serde::Serialize for Ipv4Cidr {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl core::fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}/{}", self.network(), self.mask.count_ones())
    }
}

impl Ipv4Cidr {
    /// The network containing `ip` at a validated DHCP prefix length.
    #[must_use]
    pub const fn from_prefix(ip: Ipv4Addr, prefix: PrefixLen) -> Self {
        let mask = prefix.to_mask().to_bits();
        Self {
            network: ip.to_bits() & mask,
            mask,
        }
    }

    /// A usable DHCP host, excluding the network and directed broadcast addresses.
    #[must_use]
    pub fn contains_host(self, ip: Ipv4Addr) -> bool {
        self.contains(ip)
            && ip != self.network()
            && ip != self.broadcast()
            && is_usable_unicast_ipv4(ip)
    }

    /// The network that contains `ip`. `None` if `prefix` is above 32.
    #[must_use]
    pub const fn new(ip: Ipv4Addr, prefix: u8) -> Option<Self> {
        if prefix > 32 {
            return None;
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let network = u32::from_be_bytes(ip.octets()) & mask;
        Some(Self { network, mask })
    }

    /// Parse `ADDRESS/PREFIX`, such as `192.168.50.0/24`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let (ip_s, pref_s) = s.split_once('/')?;
        let ip: Ipv4Addr = ip_s.parse().ok()?;
        let prefix: u8 = pref_s.parse().ok()?;
        Self::new(ip, prefix)
    }

    /// Whether `ip` is in this network.
    #[must_use]
    pub const fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from_be_bytes(ip.octets()) & self.mask) == self.network
    }

    /// The first address of the network.
    #[must_use]
    pub const fn network(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.network)
    }

    /// The last address of the network.
    #[must_use]
    pub const fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.network | !self.mask)
    }

    /// The prefix length, if it is from 8 to 32.
    #[must_use]
    pub fn prefix_len(self) -> Option<PrefixLen> {
        PrefixLen::from_mask(Ipv4Addr::from_bits(self.mask))
    }

    /// Whether the two networks share any address.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        let common = self.mask & other.mask;
        (self.network & common) == (other.network & common)
    }
}

/// Error returned when parsing a DHCPv4 lease duration (`<int>[s|m|h|d]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidLeaseDuration;

impl core::fmt::Display for InvalidLeaseDuration {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid lease duration (expected positive <int>[s|m|h|d])")
    }
}

impl std::error::Error for InvalidLeaseDuration {}

/// Parse a lease duration in seconds (`"43200"`) or with a unit suffix
/// (`'s'`, `'m'`, `'h'`, `'d'`, e.g. `"12h"` -> `43200`).
///
/// Durations must be within `MIN_LEASE_SECS..=MAX_LEASE_SECS` so the client and
/// server share the same lease lifetime and avoid sub-minute wake cycles.
pub fn parse_lease_duration(s: &str) -> Result<NonZeroU32, InvalidLeaseDuration> {
    if s.is_empty() {
        return Err(InvalidLeaseDuration);
    }
    let (digits, mult) = match s.as_bytes().last().copied() {
        Some(b's') => (&s[..s.len() - 1], 1u32),
        Some(b'm') => (&s[..s.len() - 1], 60u32),
        Some(b'h') => (&s[..s.len() - 1], 3_600u32),
        Some(b'd') => (&s[..s.len() - 1], 86_400u32),
        Some(b) if b.is_ascii_digit() => (s, 1u32),
        _ => return Err(InvalidLeaseDuration),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidLeaseDuration);
    }
    let val: u32 = digits.parse().map_err(|_| InvalidLeaseDuration)?;
    let secs = val.checked_mul(mult).ok_or(InvalidLeaseDuration)?;
    if !CONFIGURED_LEASE_SECS.contains(&secs) {
        return Err(InvalidLeaseDuration);
    }
    NonZeroU32::new(secs).ok_or(InvalidLeaseDuration)
}

impl std::str::FromStr for Ipv4Cidr {
    type Err = InvalidCidr;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or(InvalidCidr)
    }
}

impl TryFrom<&str> for Ipv4Cidr {
    type Error = InvalidCidr;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Return `true` for invalid endpoints or a subnet or gateway overlapping a denied CIDR
/// (prevents a rogue WAN DHCP server from colliding with LAN, admin, or VPN subnets).
#[must_use]
pub fn lease_conflicts_with_cidrs(lease: &Lease, deny: &[Ipv4Cidr]) -> bool {
    assignment_conflicts_with_cidrs(lease.ip, lease.prefix_len, lease.gateway, deny)
}

/// Whether `ip/prefix` with `gateway` has invalid endpoints or overlaps a network in
/// `deny`: the check [`lease_conflicts_with_cidrs`] makes of a lease, and
/// `dhcp4net` makes again of each change it is asked to install.
#[must_use]
pub fn assignment_conflicts_with_cidrs(
    ip: UnicastIpv4,
    prefix: PrefixLen,
    gateway: Option<UnicastIpv4>,
    deny: &[Ipv4Cidr],
) -> bool {
    let Some(cidr) = Ipv4Cidr::new(ip.get(), prefix.get()) else {
        return true;
    };
    // Check both the offer and the privileged request, even with an empty
    // deny list. Point-to-point /31 and host /32 have no reserved endpoints.
    let reserved = |addr: UnicastIpv4| {
        prefix.get() < 31 && (addr.get() == cidr.network() || addr.get() == cidr.broadcast())
    };
    if reserved(ip) || gateway.is_some_and(|gw| gw == ip || reserved(gw)) {
        return true;
    }
    deny.iter()
        .any(|&d| cidr.overlaps(d) || gateway.is_some_and(|gw| d.contains(gw.get())))
}

/// Validated DHCPv4 lease ready to apply to an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    /// The leased address.
    pub ip: UnicastIpv4,
    /// Prefix length of its network.
    pub prefix_len: PrefixLen,
    /// Default gateway, if the lease names one.
    pub gateway: Option<UnicastIpv4>,
    /// MTU the server suggests, if any.
    pub mtu: Option<Mtu>,
    /// The server that granted the lease.
    pub server_id: UnicastIpv4,
    /// Duration of the lease and when to renew it.
    pub timers: LeaseTimers,
}

/// Why a reply does not contain an acceptable lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseError {
    /// The packet is not a reply from a server.
    NotReply,
    /// The reply belongs to another transaction.
    XidMismatch,
    /// The reply is for another client.
    MacMismatch,
    /// The reply comes from a server other than the one asked.
    ServerMismatch,
    /// The reply does not identify its server.
    MissingServerId,
    /// A host cannot use the address offered.
    InvalidIp,
    /// The subnet mask is missing or invalid.
    InvalidSubnetMask,
    /// The gateway's address is invalid.
    InvalidGateway,
    /// The lease duration is missing or too short.
    InvalidLeaseTime,
}

impl core::fmt::Display for LeaseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotReply => f.write_str("packet is not a BOOTREPLY"),
            Self::XidMismatch => f.write_str("transaction ID mismatch"),
            Self::MacMismatch => f.write_str("client hardware address mismatch"),
            Self::ServerMismatch => f.write_str("unexpected DHCP server identifier"),
            Self::MissingServerId => f.write_str("missing or invalid server identifier"),
            Self::InvalidIp => f.write_str("offered IP is not a usable unicast IPv4 address"),
            Self::InvalidSubnetMask => f.write_str("invalid or non-contiguous subnet mask"),
            Self::InvalidGateway => f.write_str("invalid gateway router IPv4 address"),
            Self::InvalidLeaseTime => f.write_str("missing or zero lease duration"),
        }
    }
}

impl std::error::Error for LeaseError {}

/// Reject special-purpose non-routable IPv4 addresses per RFC 6890 / RFC 7526:
/// * `0.0.0.0/8` ("this network")
/// * `127.0.0.0/8` (loopback)
/// * `169.254.0.0/16` (APIPA link-local, RFC 3927)
/// * `192.88.99.0/24` (deprecated 6to4 relay anycast, RFC 7526)
/// * `224.0.0.0/4` (multicast)
/// * `240.0.0.0/4` (Class E reserved) and `255.255.255.255` (broadcast)
///
/// Explicitly **allows** RFC 6598 CGNAT (`100.64.0.0/10`) and RFC 1918 private
/// addresses, since residential ISPs and upstream lab routers routinely assign them.
#[must_use]
pub fn is_usable_unicast_ipv4(ip: Ipv4Addr) -> bool {
    const THIS_NET_FIRST_OCTET: u8 = 0;
    const CLASS_E_FIRST_OCTET: u8 = 240;
    const SIX_TO_FOUR_PREFIX: [u8; 3] = [192, 88, 99];

    let octets = ip.octets();
    let is_6to4 = octets[0..3] == SIX_TO_FOUR_PREFIX;
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !is_6to4
        && octets[0] != THIS_NET_FIRST_OCTET
        && octets[0] < CLASS_E_FIRST_OCTET
}

/// Convert a contiguous IPv4 subnet mask into a prefix length in `8..=32`.
#[must_use]
pub fn mask_to_prefix(mask: Ipv4Addr) -> Option<u8> {
    if mask.is_unspecified() {
        return None;
    }
    let bits = u32::from(mask);
    if (!bits).wrapping_add(1).count_ones() != 1 {
        return None;
    }
    let prefix = u8::try_from(bits.leading_ones()).ok()?;
    (8..=32).contains(&prefix).then_some(prefix)
}

/// Compute strictly ordered `(lease_secs, t1_secs, t2_secs)` with
/// `0 < t1_secs < t2_secs < lease_secs`, honoring valid server T1/T2 hints
/// when provided (RFC 2131 Section 4.4.5). Durations below [`MIN_LEASE_SECS`] are
/// rejected; durations above [`MAX_LEASE_SECS`] are clamped downward.
#[must_use]
pub fn compute_timers(
    raw_lease: u32,
    hint_t1: Option<u32>,
    hint_t2: Option<u32>,
) -> Option<(u32, u32, u32)> {
    if raw_lease < MIN_LEASE_SECS {
        return None;
    }
    let lease = raw_lease.min(MAX_LEASE_SECS);
    let default_t1 = lease / 2;
    let default_t2 = lease - (lease / 8);
    let (t1, t2) = match (hint_t1, hint_t2) {
        (Some(a), Some(b)) if a > 0 && a < b && b < lease => (a, b),
        (Some(a), None) if a > 0 && a < default_t2 => (a, default_t2),
        (None, Some(b)) if default_t1 < b && b < lease => (default_t1, b),
        _ => (default_t1, default_t2),
    };
    Some((lease, t1, t2))
}

/// Minimum `RENEWING` / `REBINDING` retransmission delay (RFC 2131 Section 4.4.5).
pub const MIN_RENEW_RETRY_SECS: u64 = 60;

/// RFC 2131 Section 4.1 exponential retransmission backoff: 4s, 8s, 16s, 32s, capped at
/// 64s, with +/-1s jitter derived from `jitter_byte`. Always in `3..=65`.
#[must_use]
pub fn retry_backoff_secs(attempt: u8, jitter_byte: u8) -> u64 {
    let shift = u32::from(attempt.min(4));
    let base = 4u64 << shift; // 4, 8, 16, 32, 64
    match jitter_byte % 3 {
        0 => base - 1,
        1 => base,
        _ => base + 1,
    }
}

/// RFC 2131 Section 4.4.5 `RENEWING` / `REBINDING` retransmission delay:
/// half the remaining seconds until the phase deadline (`T2` or `lease_secs`),
/// floored at [`MIN_RENEW_RETRY_SECS`] (60s).
#[must_use]
pub const fn renew_backoff_secs(remaining_secs: u64) -> u64 {
    let half = remaining_secs / 2;
    if half < MIN_RENEW_RETRY_SECS {
        MIN_RENEW_RETRY_SECS
    } else {
        half
    }
}

/// Validate an incoming `DHCPOFFER` or `DHCPACK` against the expected session.
pub fn validate_lease(
    pkt: &Packet,
    expected_xid: u32,
    expected_mac: [u8; 6],
    expected_server: Option<Ipv4Addr>,
) -> Result<Lease, LeaseError> {
    if pkt.op != OP_BOOTREPLY {
        return Err(LeaseError::NotReply);
    }
    if pkt.xid != expected_xid {
        return Err(LeaseError::XidMismatch);
    }
    if pkt.mac != expected_mac {
        return Err(LeaseError::MacMismatch);
    }
    let server_id = pkt
        .server_id
        .and_then(UnicastIpv4::new)
        .ok_or(LeaseError::MissingServerId)?;
    if expected_server.is_some_and(|expected| server_id.get() != expected) {
        return Err(LeaseError::ServerMismatch);
    }
    let ip = UnicastIpv4::new(pkt.yiaddr).ok_or(LeaseError::InvalidIp)?;
    let prefix_len = match pkt.subnet_mask {
        Some(mask) => PrefixLen::from_mask(mask).ok_or(LeaseError::InvalidSubnetMask)?,
        None => PrefixLen::HOST,
    };
    let gateway = match pkt.router {
        Some(gw) => Some(UnicastIpv4::new(gw).ok_or(LeaseError::InvalidGateway)?),
        None => None,
    };
    let mtu = pkt.mtu.and_then(Mtu::new);
    let raw_lease = pkt.lease_time.ok_or(LeaseError::InvalidLeaseTime)?;
    let timers = LeaseTimers::new(raw_lease, pkt.renewal_time, pkt.rebinding_time)
        .ok_or(LeaseError::InvalidLeaseTime)?;

    Ok(Lease {
        ip,
        prefix_len,
        gateway,
        mtu,
        server_id,
        timers,
    })
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
