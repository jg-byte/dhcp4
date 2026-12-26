// SPDX-License-Identifier: GPL-3.0-only

//! DHCPv4 server address pool (RFC 2131).
//!
//! * **Configuration**: optional router (Option 3), DNS (Option 6),
//!   NTP (Option 42), domain name (Option 15), MTU (Option 26), and static
//!   MAC -> IP reservations.
//! * **Lease table**: preallocated, for at most [`MAX_POOL_SIZE`] addresses.
//! * **Offers**: an offered address is held for its client for [`OFFER_HOLD`].
//! * **Conflict probing** (optional): a fresh address is held while a separate
//!   helper process ARP-probes it, and offered only if no other host answers.
//!   See [`Pool::handle_probed`].
//! * **`DHCPDECLINE` quarantine** (RFC 2131 Section 4.3.3, 600s): a declined
//!   address is not offered again until it ends.
//! * **Rate limiting**: a [`Pool`] admits requests through a [`RateLimiter`]; the default,
//!   [`LocalRateLimiter`], paces each client and the whole pool in this process.
//! * **Saved leases**: the server saves a changed lease table to a
//!   [`LeaseStore`] before acknowledging the lease.
#![cfg_attr(
    target_os = "linux",
    doc = "  The default [`FileLeaseStore`] keeps one file per interface."
)]

#[cfg(any(target_os = "linux", test))]
pub(crate) mod activation;
mod allocation;
mod clock;
mod persistence;
mod protocol;
mod reservations;
pub use reservations::ReservationError;
pub mod rate_limit;
#[cfg(any(target_os = "linux", test))]
pub mod runner;
mod spec;
mod store;
pub(crate) use spec::PoolSpec;

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::num::{NonZeroU32, NonZeroU64};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::lease::{
    MAX_LEASE_SECS, MIN_LEASE_SECS, PrefixLen, UnicastIpv4, is_usable_unicast_ipv4,
};
pub use crate::netlink::{IfaceName, InvalidIfaceName, MAX_IFACE_NAME_LEN, is_valid_iface_name};
use crate::wire::{ClientId, DnrOption, DomainName, MAX_PACKET_LEN, Mtu, Packet};
use clock::Lifetime;
pub use clock::MonoTime;
pub use rate_limit::{
    DEFAULT_GCRA, DEFAULT_PER_MAC_GCRA, Gcra, LocalRateLimiter, PerMacGcra, RateLimiter,
};
pub use spec::{default_pool_range, parse_pool_spec};
#[cfg(target_os = "linux")]
pub use store::{BootClock, FileLeaseStore};
pub use store::{LeaseStore, SavedLeases};

/// True if `ip` is a usable host unicast address inside `(server_id & mask)` and
/// is neither the subnet's network address nor its directed broadcast address.
#[must_use]
pub(crate) fn is_valid_subnet_host(ip: Ipv4Addr, server_id: Ipv4Addr, prefix: PrefixLen) -> bool {
    if !is_usable_unicast_ipv4(ip) {
        return false;
    }
    let mask = u32::from(prefix.to_mask());
    let net = u32::from(server_id) & mask;
    let v = u32::from(ip);
    if (v & mask) != net {
        return false;
    }
    if prefix.get() < 31 {
        let bcast = net | !mask;
        if v == net || v == bcast {
            return false;
        }
    }
    true
}

/// Maximum dynamic pool size (supports up to a `/20` subnet).
pub const MAX_POOL_SIZE: usize = 4096;

/// How long an offered IP is held for the discovering MAC before returning to free.
pub const OFFER_HOLD: Duration = Duration::from_secs(30);

/// How long a `DHCPDECLINE`d IP is quarantined from reallocation (RFC 2131 Section 4.3.3).
/// An address another host answered an ARP probe for is quarantined as long.
pub const DECLINE_QUARANTINE: Duration = Duration::from_secs(600);

/// How long a fresh address is held for a client while it is probed for
/// conflicts, before it returns to free if no result arrives.
pub const PROBE_HOLD: Duration = Duration::from_secs(5);

/// Why a lease pool cannot be created.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PoolError {
    /// The lease duration is outside the accepted range.
    #[error("lease duration must be {MIN_LEASE_SECS}..={MAX_LEASE_SECS} seconds")]
    Lease,
    /// An address, described by the text, is not a usable host in the server's
    /// subnet.
    #[error("{0} address {1} is not an available host in the server subnet")]
    Host(&'static str, UnicastIpv4),
    /// The dynamic range ends before it starts.
    #[error("pool start exceeds end")]
    Reversed,
    /// The dynamic range contains the server's own address.
    #[error("dynamic range includes the server address")]
    IncludesServer,
    /// The dynamic range or a reservation contains the gateway's address.
    #[error("dynamic range or reservation includes gateway address {0}")]
    IncludesGateway(UnicastIpv4),
    /// The pool has more addresses than it may.
    #[error("pool and reservations exceed {MAX_POOL_SIZE} hosts")]
    Capacity,
    /// A reservation needs an individual, nonzero hardware address.
    #[error("reservation requires a nonzero unicast MAC")]
    InvalidReservationMac,
    /// Two reservations share an address or a hardware address. Holds the
    /// address.
    #[error("duplicate reservation MAC or IP at {0}")]
    DuplicateReservation(UnicastIpv4),
    /// The same relay is listed twice. Holds its source and gateway addresses.
    #[error("relay {0} through {1} is listed twice")]
    DuplicateRelay(UnicastIpv4, UnicastIpv4),
    /// The relay hop limit is outside the accepted range.
    #[error("relay hops must be 1..={MAX_RELAY_HOPS}")]
    RelayHops,
}

/// The most relay hops a relayed request may count, by default (RFC 1542
/// Section 4.1.1 recommends relays discard beyond four).
pub const DEFAULT_RELAY_HOPS: u8 = 4;
/// The most relay hops a pool may be configured to accept (RFC 1542 Section
/// 4.1.1: relays discard requests beyond 16).
pub const MAX_RELAY_HOPS: u8 = 16;

/// A relay agent authorized to forward a pool's clients: requests it sends
/// from `source`, naming `gateway`, its address on the clients' network, as
/// their `giaddr`. Both must match: a relay authorized for one network gains
/// no authority over another.
///
/// This authorizes, it does not authenticate: anyone able to send from
/// `source` passes. Filter relay-facing links so that only the relay can.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Relay {
    /// Address the relay sends from.
    pub source: UnicastIpv4,
    /// The relay's address on the clients' network.
    pub gateway: UnicastIpv4,
}

/// General-purpose DHCPv4 server pool configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolConfig {
    /// The server's address on the clients' network.
    pub server_id: UnicastIpv4,
    /// Prefix length of that network.
    pub subnet_mask: PrefixLen,
    /// First address of the dynamic range.
    pub pool_start: UnicastIpv4,
    /// Last address of the dynamic range.
    pub pool_end: UnicastIpv4,
    /// Lease duration in seconds.
    pub lease_secs: NonZeroU32,
    /// Default gateway to advertise.
    pub router: Option<UnicastIpv4>,
    /// DNS servers to advertise.
    pub dns_servers: Vec<UnicastIpv4>,
    /// NTP servers to advertise.
    pub ntp_servers: Vec<UnicastIpv4>,
    /// Domain name to advertise.
    pub domain_name: Option<DomainName>,
    /// MTU to advertise.
    pub mtu: Option<Mtu>,
    /// Optional RFC 9463 Option 162 (DNR encrypted DNS) encoded payload.
    pub dnr: Option<DnrOption>,
    /// The relays whose requests (`giaddr != 0`) this pool may answer; none
    /// by default, and then it answers no relayed request.
    pub relays: Vec<Relay>,
    /// The most relay hops a relayed request may count.
    pub relay_hops: u8,
    /// Keep validated Option 12 names in memory for current bindings.
    pub preserve_client_name: bool,
    /// Hardware addresses and the address reserved for each.
    pub reservations: Vec<([u8; 6], UnicastIpv4)>,
}

impl PoolConfig {
    /// Whether this pool may answer a request relayed through `giaddr`,
    /// counting `hops`, that arrived from `source` on the pool's interface:
    /// sent from UDP port 67 by one of its [`Relay`]s, exactly as listed,
    /// within [`PoolConfig::relay_hops`].
    ///
    /// Relays that send from other ports (RFC 8357) are refused on purpose.
    /// Decide this before handing the request to the pool, which sees only
    /// `giaddr`.
    #[must_use]
    pub fn admits_relay(&self, source: SocketAddrV4, giaddr: Ipv4Addr, hops: u8) -> bool {
        source.port() == crate::wire::DHCP_SERVER_PORT
            && hops <= self.relay_hops
            && self
                .relays
                .iter()
                .any(|r| r.source.get() == *source.ip() && r.gateway.get() == giaddr)
    }

    /// Whether `giaddr` is the gateway of one of this pool's relays.
    fn relays_through(&self, giaddr: Ipv4Addr) -> bool {
        self.relays.iter().any(|r| r.gateway.get() == giaddr)
    }

    /// The addresses a pool built from this configuration allocates, as
    /// [`Pool::addresses`] lists them: its range, then each reserved address
    /// outside it.
    pub fn allocatable(&self) -> impl Iterator<Item = RangeInclusive<Ipv4Addr>> + '_ {
        let range = self.pool_start.get()..=self.pool_end.get();
        let outside = self
            .reservations
            .iter()
            .map(|(_, ip)| ip.get())
            .filter(move |ip| !(self.pool_start.get()..=self.pool_end.get()).contains(ip));
        std::iter::once(range).chain(outside.map(|ip| ip..=ip))
    }

    /// How long a bound lease lasts.
    #[must_use]
    pub fn lease_duration(&self) -> Duration {
        Duration::from_secs(u64::from(self.lease_secs.get()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Client {
    mac: [u8; 6],
    id: Option<crate::wire::ClientId>,
}

impl From<[u8; 6]> for Client {
    fn from(mac: [u8; 6]) -> Self {
        Self { mac, id: None }
    }
}

impl Client {
    fn key(&self) -> ClientKey<'_> {
        self.id
            .as_ref()
            .map_or(ClientKey::Hardware(self.mac), ClientKey::Identifier)
    }
}

#[derive(PartialEq, Eq)]
enum ClientKey<'a> {
    Hardware([u8; 6]),
    Identifier(&'a crate::wire::ClientId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Binding {
    client: Client,
    hostname: Option<crate::wire::Hostname>,
    lifetime: Lifetime,
}

impl Binding {
    /// Whether the binding is `client`'s (same client key).
    fn is(&self, client: &Client) -> bool {
        self.client.key() == client.key()
    }
}

/// Names one probe of an address. A pool never issues the same ID twice, so
/// an outcome can only ever finish the probe it was for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProbeId(NonZeroU64);

/// Names one pool among all made in this process, so that an offer is
/// finished only by the pool that made it: two pools issue the same
/// [`ProbeId`]s, and may even hold the same addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PoolId(NonZeroU64);

impl PoolId {
    /// A pool ID never minted before in this process (until 2^64 - 1 have
    /// been, which no process lives to see).
    fn mint() -> Self {
        // An independent counter: it orders nothing else, so Relaxed will do.
        static NEXT: AtomicU64 = AtomicU64::new(1);
        loop {
            if let Some(id) = NonZeroU64::new(NEXT.fetch_add(1, Ordering::Relaxed)) {
                return Self(id);
            }
        }
    }
}

/// An address held for a client while one probe of it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Probe {
    binding: Binding,
    id: ProbeId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lease {
    Free,
    /// Held for a client while it is probed for conflicts; not yet offered,
    /// so it can be neither acknowledged nor declined.
    Probing(Probe),
    Offered(Binding),
    Bound(Binding),
    /// A saved lease displaced by new policy. Only its original client can
    /// release it. It cannot renew or prevent that client getting another IP.
    Retired(Binding),
    Quarantined(Lifetime),
}

/// An input to a slot's state machine ([`Slot::on`]), carrying what its
/// transition needs: the client it comes from, and for a binding its lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeaseEvent<'a> {
    /// Offer the address to the client.
    Offer(&'a Client),
    /// Hold the free address for the client while probe `id` runs.
    Probe {
        client: &'a Client,
        id: ProbeId,
    },
    /// Probe `id` ended with `outcome`.
    ProbeFinished {
        id: ProbeId,
        outcome: ProbeOutcome,
    },
    Bind(&'a Client, Lifetime),
    Restore {
        client: &'a Client,
        lifetime: Lifetime,
        eligible: bool,
    },
    Release(&'a Client),
    Decline(&'a Client),
    /// The client took another address.
    Supersede(&'a Client),
}

/// How a client's DISCOVER is answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Allocation {
    /// Offer this address now.
    Offer(Ipv4Addr),
    /// Probe this address, now held for the client, before offering it.
    Probe(Ipv4Addr, ProbeId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Slot {
    lease: Lease,
    /// Reservation owner for this address (O(1) lookup).
    reserved_for: Option<[u8; 6]>,
}

impl Slot {
    fn client_name(&self, now: MonoTime) -> Option<&crate::wire::Hostname> {
        let Lease::Bound(binding) = &self.lease else {
            return None;
        };
        if binding.lifetime.passed(now) {
            return None;
        }
        binding.hostname.as_ref()
    }
}

/// Where the server should send its reply (RFC 2131 Section 4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyTarget {
    /// To every host on the interface.
    Broadcast,
    /// To the client's own address.
    Unicast(UnicastIpv4),
    /// RFC 2131 Section 4.1 / RFC 3046: unicast back to relay agent `giaddr` on UDP port 67.
    Relay(UnicastIpv4),
}

/// Bounded per-interface DHCPv4 lease pool.
///
/// A clone is another pool, with its own [`PoolId`]: it cannot finish the
/// original's offers, nor the original its.
#[derive(Debug)]
pub struct Pool<L = LocalRateLimiter> {
    id: PoolId,
    cfg: PoolConfig,
    dns_wire: Vec<Ipv4Addr>,
    ntp_wire: Vec<Ipv4Addr>,
    start_u32: u32,
    extra_reserved: Vec<Ipv4Addr>,
    // Saved claims outside the current layout. Never candidates for allocation.
    withdrawn: BTreeMap<Ipv4Addr, persistence::Claim>,
    slots: Vec<Slot>,
    next_free: usize,
    limiter: L,
    dirty: bool,
    // Pending names expire even when no lease is saved or acknowledged.
    pending_name_expiry: Option<Lifetime>,
    /// The ID the next probe gets.
    next_probe: ProbeId,
}

impl<L: Clone> Clone for Pool<L> {
    fn clone(&self) -> Self {
        Self {
            id: PoolId::mint(),
            cfg: self.cfg.clone(),
            dns_wire: self.dns_wire.clone(),
            ntp_wire: self.ntp_wire.clone(),
            start_u32: self.start_u32,
            extra_reserved: self.extra_reserved.clone(),
            withdrawn: self.withdrawn.clone(),
            slots: self.slots.clone(),
            next_free: self.next_free,
            limiter: self.limiter.clone(),
            dirty: self.dirty,
            pending_name_expiry: self.pending_name_expiry,
            next_probe: self.next_probe,
        }
    }
}

/// What to do with a client packet when conflict probing is on
/// ([`Pool::handle_probed`]).
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Send this reply: `(target, packet, len)`, as from [`Pool::handle`].
    Reply(ReplyTarget, [u8; MAX_PACKET_LEN], usize),
    /// Probe the offer's address for conflicts, then give the offer back to
    /// [`Pool::finish_probe`] with the outcome.
    Probe(PendingOffer),
}

/// A DISCOVER whose answer waits on a probe of the address held for it.
///
/// Only a pool makes one, and only that pool can finish it: it names the
/// pool, and keeps the DISCOVER itself, so whoever runs the probe reports an
/// outcome and nothing else. It cannot be copied, so it is finished at most
/// once.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct PendingOffer {
    pool: PoolId,
    id: ProbeId,
    addr: Ipv4Addr,
    packet: Packet,
}

impl PendingOffer {
    /// The pool that made this offer, and alone can finish it.
    #[must_use]
    pub fn pool(&self) -> PoolId {
        self.pool
    }

    /// The probe this offer waits on.
    #[must_use]
    pub fn id(&self) -> ProbeId {
        self.id
    }

    /// The address to probe.
    #[must_use]
    pub fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    /// The client's hardware address, whose own ARP is no conflict.
    #[must_use]
    pub fn mac(&self) -> [u8; 6] {
        self.packet.mac
    }
}

/// What an address managed by a pool is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AddressState {
    /// No client has it.
    Free,
    /// Held for a client while it is probed for conflicts.
    Probing,
    /// Offered to a client, not yet bound.
    Offered,
    /// Bound to a client: an active lease.
    Bound,
    /// Withheld after a conflict, a decline or a change in reservations.
    Quarantined,
}

/// One address as a pool holds it at some moment: a read-only snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressView {
    /// The address.
    pub addr: Ipv4Addr,
    /// What the address is being used for.
    pub state: AddressState,
    /// The client holding it, if probing, offered or bound: hardware address
    /// and client identifier.
    pub holder: Option<([u8; 6], Option<ClientId>)>,
    /// Until the state lapses; zero if it never does.
    pub remaining: Duration,
    /// The hardware address it is reserved for, if any.
    pub reserved_for: Option<[u8; 6]>,
}

/// How probing an address for conflicts ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Probes were sent and no other host answered: no conflict was observed.
    /// That is not proof no other host uses the address, only that none said so.
    NoConflict,
    /// Another host uses the address.
    Conflict,
    /// Probing failed, was refused or timed out: nothing is known.
    Failed,
}

/// How an address the client does not already hold is assigned to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Assign {
    /// Offered at once; a client's reservation counts as its binding.
    Directly,
    /// Offered only once a probe finds no other host using it. A reservation
    /// says who may have an address, not that it is unused, so it binds
    /// nothing by itself: a reserved client gets its address by DISCOVER.
    AfterProbe,
}

/// A packet's outcome: a reply, or an address to probe before replying.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision {
    Reply(ReplyDecision),
    Probe(Ipv4Addr, ProbeId),
}

/// The pool's response before wire encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReplyDecision {
    target: ReplyTarget,
    flags: u16,
    reply: Reply,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    Offer(Ipv4Addr),
    LeaseAck(Ipv4Addr),
    InformAck,
    Nak,
}

impl Pool {
    /// Compatibility constructor. Use [`Self::try_new`] for diagnostics.
    #[must_use]
    pub fn new(cfg: PoolConfig) -> Option<Self> {
        Self::try_new(cfg).ok()
    }

    /// Validate and construct a pre-allocated lease pool that keeps its
    /// request budgets in this process.
    pub fn try_new(cfg: PoolConfig) -> Result<Self, PoolError> {
        Self::try_with_rate_limiter(cfg, LocalRateLimiter::default())
    }
}

impl<L: RateLimiter> Pool<L> {
    /// Validate and construct a pre-allocated lease pool that admits requests
    /// through `limiter`.
    pub fn try_with_rate_limiter(cfg: PoolConfig, limiter: L) -> Result<Self, PoolError> {
        let (slots, extra_reserved) = cfg.layout(&cfg.reservations)?;
        let dns_wire = cfg.dns_servers.iter().map(|ip| ip.get()).collect();
        let ntp_wire = cfg.ntp_servers.iter().map(|ip| ip.get()).collect();
        Ok(Self {
            id: PoolId::mint(),
            start_u32: u32::from(cfg.pool_start.get()),
            cfg,
            dns_wire,
            ntp_wire,
            extra_reserved,
            withdrawn: BTreeMap::new(),
            slots,
            next_free: 0,
            limiter,
            dirty: false,
            pending_name_expiry: None,
            next_probe: ProbeId(NonZeroU64::MIN),
        })
    }
}

impl PoolConfig {
    // Startup and live reservation changes enforce the same address policy.
    fn layout(
        &self,
        reservations: &[([u8; 6], UnicastIpv4)],
    ) -> Result<(Vec<Slot>, Vec<Ipv4Addr>), PoolError> {
        if !(MIN_LEASE_SECS..=MAX_LEASE_SECS).contains(&self.lease_secs.get()) {
            return Err(PoolError::Lease);
        }
        let prefix = self.subnet_mask;
        let srv_ip = self.server_id.get();
        for (field, ip) in [
            ("server", self.server_id),
            ("start", self.pool_start),
            ("end", self.pool_end),
        ] {
            if !is_valid_subnet_host(ip.get(), srv_ip, prefix) {
                return Err(PoolError::Host(field, ip));
            }
        }
        let start = u32::from(self.pool_start.get());
        let end = u32::from(self.pool_end.get());
        if start > end {
            return Err(PoolError::Reversed);
        }
        if (start..=end).contains(&u32::from(srv_ip)) {
            return Err(PoolError::IncludesServer);
        }
        let span = usize::try_from(end - start)
            .ok()
            .and_then(|n| n.checked_add(1))
            .filter(|n| *n <= MAX_POOL_SIZE)
            .ok_or(PoolError::Capacity)?;
        if reservations.len() > MAX_POOL_SIZE {
            return Err(PoolError::Capacity);
        }
        let mut extra_count = 0;
        let mut macs = std::collections::BTreeSet::new();
        let mut ips = std::collections::BTreeSet::new();
        for &(mac, ip) in reservations {
            if crate::wire::UnicastMac::new(mac).is_none() {
                return Err(PoolError::InvalidReservationMac);
            }
            if !is_valid_subnet_host(ip.get(), srv_ip, prefix) || ip == self.server_id {
                return Err(PoolError::Host("reservation", ip));
            }
            if !macs.insert(mac) || !ips.insert(ip.get()) {
                return Err(PoolError::DuplicateReservation(ip));
            }
            if !(start..=end).contains(&u32::from(ip.get())) {
                extra_count += 1;
            }
        }
        if span + extra_count > MAX_POOL_SIZE {
            return Err(PoolError::Capacity);
        }
        let allocated = |ip: UnicastIpv4| {
            (start..=end).contains(&u32::from(ip.get())) || ips.contains(&ip.get())
        };
        if let Some(router) = self.router.filter(|&ip| allocated(ip)) {
            return Err(PoolError::IncludesGateway(router));
        }
        if !(1..=MAX_RELAY_HOPS).contains(&self.relay_hops) {
            return Err(PoolError::RelayHops);
        }
        for (i, relay) in self.relays.iter().enumerate() {
            let gateway = relay.gateway;
            if !is_valid_subnet_host(gateway.get(), srv_ip, prefix) || gateway == self.server_id {
                return Err(PoolError::Host("relay gateway", gateway));
            }
            if allocated(gateway) {
                return Err(PoolError::IncludesGateway(gateway));
            }
            if self.relays[..i].contains(relay) {
                return Err(PoolError::DuplicateRelay(relay.source, gateway));
            }
        }
        let mut slots = Vec::with_capacity(span + extra_count);
        slots.resize(span, Slot::FREE);
        let mut extra_reserved = Vec::with_capacity(extra_count);
        for &(m, ip) in reservations {
            let v = u32::from(ip.get());
            if (start..=end).contains(&v) {
                slots[usize::try_from(v - start).map_err(|_| PoolError::Capacity)?].reserved_for =
                    Some(m);
            } else {
                extra_reserved.push(ip.get());
                slots.push(Slot {
                    reserved_for: Some(m),
                    ..Slot::FREE
                });
            }
        }
        Ok((slots, extra_reserved))
    }
}

impl<L> Pool<L> {
    /// Read-only view of the validated pool configuration.
    #[must_use]
    pub fn config(&self) -> &PoolConfig {
        &self.cfg
    }

    /// Every address the pool manages, as it stands at `now`: its range, then
    /// any reserved address outside it.
    pub fn addresses(&self, now: MonoTime) -> impl Iterator<Item = AddressView> + '_ {
        self.addresses_with_slots(now).map(|(view, _)| view)
    }

    // Keep the source slot alongside each view for scoped inventory queries.
    fn addresses_with_slots(&self, now: MonoTime) -> impl Iterator<Item = (AddressView, &Slot)> {
        self.slots.iter().enumerate().map(move |(idx, slot)| {
            let (state, holder, lifetime) = match slot.active(now) {
                Lease::Free => (AddressState::Free, None, None),
                Lease::Probing(Probe { binding: b, .. }) => {
                    (AddressState::Probing, Some(b.client), Some(b.lifetime))
                }
                Lease::Offered(b) => (AddressState::Offered, Some(b.client), Some(b.lifetime)),
                Lease::Bound(b) => (AddressState::Bound, Some(b.client), Some(b.lifetime)),
                Lease::Retired(Binding { lifetime, .. }) | Lease::Quarantined(lifetime) => {
                    (AddressState::Quarantined, None, Some(lifetime))
                }
            };
            let view = AddressView {
                addr: self.ip_of(idx),
                state,
                holder: holder.map(|c| (c.mac, c.id)),
                remaining: lifetime.map_or(Duration::ZERO, |l| l.remaining(now)),
                reserved_for: slot.reserved_for,
            };
            (view, slot)
        })
    }

    /// The client's untrusted Option 12 label, only for a current binding
    /// in a pool that opted in. Names are never saved to lease snapshots.
    #[must_use]
    pub fn client_name(&self, addr: Ipv4Addr, now: MonoTime) -> Option<&str> {
        self.slots[self.index_of(addr)?]
            .client_name(now)
            .map(crate::wire::Hostname::as_str)
    }

    /// Returns `true` if a binding or quarantine changed since the last call, and clears the flag.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::replace(&mut self.dirty, false)
    }
}

// Verification-only oracle shared by the Kani proofs and the `server` fuzz
// target. The detached fuzz workspace explicitly enables the helpers.
#[cfg(any(kani, feature = "fuzz-support"))]
impl<L> Pool<L> {
    /// Global structural and security invariant `I(pool, now)`:
    /// 1. `next_free < slots.len() <= MAX_POOL_SIZE`.
    /// 2. Each slot's `reserved_for` is exactly the configured owner of its IP.
    /// 3. Every slot is a valid host address distinct from the server,
    ///    advertised router and relay gateways.
    /// 4. A reserved slot is only ever held by its owner MAC, and a MAC with a
    ///    reservation only ever holds its reserved IP.
    /// 5. No two live bindings share a client key.
    /// 6. Withdrawn addresses have no allocatable slot.
    #[must_use]
    pub fn invariant_holds(&self, now: MonoTime) -> bool {
        let slot_count = self.slots.len();
        if self.next_free >= slot_count
            || slot_count > MAX_POOL_SIZE
            || self.withdrawn.keys().any(|&ip| self.index_of(ip).is_some())
        {
            return false;
        }

        for (index, slot) in self.slots.iter().enumerate() {
            let ip = self.ip_of(index);
            if ip == self.cfg.server_id.get()
                || self.cfg.router.is_some_and(|router| router.get() == ip)
                || self.cfg.relays_through(ip)
                || !is_valid_subnet_host(ip, self.cfg.server_id.get(), self.cfg.subnet_mask)
            {
                return false;
            }
            let owner = self
                .cfg
                .reservations
                .iter()
                .find_map(|&(mac, reserved_ip)| (reserved_ip.get() == ip).then_some(mac));
            if slot.reserved_for != owner {
                return false;
            }

            if let Lease::Probing(Probe { binding, .. })
            | Lease::Offered(binding)
            | Lease::Bound(binding) = slot.active(now)
            {
                if slot
                    .reserved_for
                    .is_some_and(|mac| mac != binding.client.mac)
                {
                    return false;
                }
                if self
                    .reserved_ip_for_mac(binding.client.mac)
                    .is_some_and(|reserved_ip| reserved_ip != ip)
                {
                    return false;
                }
                if self.slots[index + 1..]
                    .iter()
                    .any(|later_slot| later_slot.claimed_by(&binding.client, now))
                {
                    return false;
                }
            }
        }
        true
    }

    /// `true` if `ip` is an address this pool can hand out (dynamic range or a
    /// reservation outside it).
    #[must_use]
    pub fn owns_ip(&self, ip: Ipv4Addr) -> bool {
        self.index_of(ip).is_some()
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
