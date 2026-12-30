// SPDX-License-Identifier: GPL-3.0-only

//! DHCPv4 server (RFC 2131).
//!
//! Use [`Server`] to coordinate interfaces, pools, probes and durable replies.
//! [`Pool`] is the lower-level, in-memory allocator for a single subnet.
//!
//! * **Configuration**: optional router (Option 3), DNS (Option 6),
//!   NTP (Option 42), domain name (Option 15), MTU (Option 26), and static
//!   MAC -> IP reservations.
//! * **Lease table**: allocated once, for at most [`MAX_POOL_SIZE`] addresses.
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
    doc = "  Persistent servers default to [`SqliteLeaseStore`]. [`FileLeaseStore`] keeps one snapshot per interface."
)]

#[cfg(any(target_os = "linux", test))]
pub(crate) mod activation;
mod allocation;
mod clock;
mod network;
mod persistence;
mod protocol;
pub mod rate_limit;
mod reservations;
pub mod runner;
mod spec;
mod store;
mod transaction;
pub(crate) use spec::PoolSpec;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::num::{NonZeroU32, NonZeroU64};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::lease::{MAX_LEASE_SECS, MIN_LEASE_SECS, UnicastIpv4};
pub use crate::netlink::{IfaceName, InvalidIfaceName, MAX_IFACE_NAME_LEN, is_valid_iface_name};
use crate::wire::{ClientId, DnrOption, DomainName, MAX_PACKET_LEN, Mtu, Packet};
use clock::Lifetime;
pub use clock::MonoTime;
use network::AuthorizedRelay;
pub use network::{ClientSubnet, ServerIdentifier};
pub use rate_limit::{
    DEFAULT_GCRA, DEFAULT_PER_MAC_GCRA, Gcra, LocalRateLimiter, PerMacGcra, RateLimiter,
};
pub use reservations::{Reservation, ReservationError};
pub use runner::{ProbeRequest, ReplyDatagram, Server, ServerAction};
pub use spec::{default_pool_range, parse_pool_spec};
#[cfg(target_os = "linux")]
pub use store::FileLeaseStore;
pub use store::{
    BootClock, LeaseBatch, LeaseChange, LeaseRecord, LeaseState, LeaseStore, SqliteLeaseStore,
};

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
    /// A server outside the client subnet can only serve it through a relay.
    #[error("an off-subnet server requires a relay")]
    MissingRelay,
    /// An address is not a usable host in the client subnet.
    #[error("{0} address {1} is not an available host in the client subnet")]
    Host(&'static str, UnicastIpv4),
    /// A range with valid endpoints crosses an unusable address block.
    #[error("dynamic range includes unusable address {0}")]
    UnusableAddress(Ipv4Addr),
    /// The dynamic range ends before it starts.
    #[error("pool start exceeds end")]
    Reversed,
    /// An exclusion must fall within the configured dynamic range.
    #[error("excluded address {0} is outside the dynamic range")]
    Exclusion(Ipv4Addr),
    /// The dynamic range contains the server's own address.
    #[error("dynamic range includes the server address")]
    IncludesServer,
    /// The dynamic range or a reservation contains the gateway's address.
    #[error("dynamic range or reservation includes gateway address {0}")]
    IncludesGateway(UnicastIpv4),
    /// A client could receive an address trusted as a relay source.
    #[error("dynamic range or reservation includes relay source {0}")]
    IncludesRelaySource(UnicastIpv4),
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    /// Address the relay sends from.
    pub source: UnicastIpv4,
    /// The relay's address on the clients' network.
    pub gateway: UnicastIpv4,
}

/// General-purpose DHCPv4 server pool configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolConfig {
    /// Reachable server identifier (Option 54). Relayed pools can share it.
    pub server_id: ServerIdentifier,
    /// Address space from which this pool allocates client leases.
    pub subnet: ClientSubnet,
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
    /// Retain valid DHCPREQUEST Option 12 names for active server inventory.
    pub preserve_client_name: bool,
    /// Addresses in the dynamic range that may never be leased or reserved.
    pub exclusions: BTreeSet<Ipv4Addr>,
    /// Offer addresses only to clients with a MAC reservation.
    pub reservations_only: bool,
    /// Hardware addresses and the address reserved for each.
    pub reservations: Vec<Reservation>,
}

impl PoolConfig {
    /// An off-link identifier requires relay admission even for the first pool.
    pub(crate) fn server_on_link(&self) -> bool {
        self.subnet.cidr().contains(self.server_id.get())
    }

    /// A reservation reload can enable any non-excluded slot, even in
    /// reservations-only mode.
    fn has_dynamic_slot(&self, ip: Ipv4Addr) -> bool {
        self.dynamic_range().contains(&ip) && !self.exclusions.contains(&ip)
    }

    pub(crate) fn may_assign(&self, address: UnicastIpv4) -> bool {
        self.has_dynamic_slot(address.get())
            || self.reservations.iter().any(|&(_, ip)| ip == address)
    }

    pub(crate) fn check_relay_sources(&self, relays: &[Relay]) -> Result<(), PoolError> {
        if let Some(relay) = relays.iter().find(|r| self.may_assign(r.source)) {
            return Err(PoolError::IncludesRelaySource(relay.source));
        }
        Ok(())
    }

    fn dynamic_range(&self) -> RangeInclusive<Ipv4Addr> {
        self.pool_start.get()..=self.pool_end.get()
    }

    fn checked_span(&self) -> Result<usize, PoolError> {
        let subnet = self.subnet.cidr();
        for (field, ip) in [("start", self.pool_start), ("end", self.pool_end)] {
            if !subnet.contains_host(ip.get()) {
                return Err(PoolError::Host(field, ip));
            }
        }
        let start = u32::from(self.pool_start.get());
        let end = u32::from(self.pool_end.get());
        let distance = end.checked_sub(start).ok_or(PoolError::Reversed)?;
        if self.has_dynamic_slot(self.server_id.get()) {
            return Err(PoolError::IncludesServer);
        }
        let span = usize::try_from(distance)
            .ok()
            .and_then(|n| n.checked_add(1))
            .filter(|n| *n <= MAX_POOL_SIZE)
            .ok_or(PoolError::Capacity)?;
        // A special-use block can lie entirely between valid endpoints.
        // Bound the work by MAX_POOL_SIZE before checking the interior.
        for ip in (start..end).skip(1).map(Ipv4Addr::from) {
            if !subnet.contains_host(ip) {
                return Err(PoolError::UnusableAddress(ip));
            }
        }
        Ok(span)
    }

    /// The addresses a pool built from this configuration can allocate.
    pub fn allocatable(&self) -> impl Iterator<Item = RangeInclusive<Ipv4Addr>> + '_ {
        self.probe_ranges(false)
    }

    /// The helper's allowlist is fixed at startup. With live reload it must
    /// also cover every address that could acquire a reservation later.
    pub(crate) fn probe_ranges(
        &self,
        reload: bool,
    ) -> impl Iterator<Item = RangeInclusive<Ipv4Addr>> + '_ {
        let reserved_only = self.reservations_only && !reload;
        let mut start = u32::from(self.pool_start.get());
        let end = u32::from(self.pool_end.get());
        let gaps = self
            .exclusions
            .iter()
            .map(|&ip| u32::from(ip))
            .chain(std::iter::once(end.saturating_add(1)))
            .filter_map(move |stop| {
                let first = start;
                start = stop.saturating_add(1);
                (!reserved_only && first < stop)
                    .then(|| Ipv4Addr::from(first)..=Ipv4Addr::from(stop - 1))
            });
        let outside = self
            .reservations
            .iter()
            .map(|(_, ip)| ip.get())
            .filter(move |ip| reserved_only || !self.dynamic_range().contains(ip));
        gaps.chain(outside.map(|ip| ip..=ip))
    }

    /// How long a bound lease lasts.
    #[must_use]
    pub fn lease_duration(&self) -> Duration {
        Duration::from_secs(u64::from(self.lease_secs.get()))
    }
}

/// Hardware address and optional DHCP client identifier of a lease holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseOwner {
    /// Client hardware address.
    pub mac: [u8; 6],
    /// Option 61, including its type octet. Takes precedence over the MAC.
    pub id: Option<crate::wire::ClientId>,
}

use LeaseOwner as Client;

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
    /// Whether an unreserved slot may be offered to any client.
    dynamic: bool,
    lease: Lease,
    /// Reservation owner for this address (O(1) lookup).
    reserved_for: Option<[u8; 6]>,
}

/// Transport metadata paired with a received request for [`Pool::handle_from`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Origin {
    /// Source reported by the receiving socket.
    pub source: SocketAddrV4,
    /// The hops field in the BOOTP header.
    pub hops: u8,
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

/// Unsuccessful address allocations over the lifetime of one pool.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocationStats {
    /// Searches that exhausted the dynamic range, included in `failures`.
    pub exhaustions: u64,
    /// Eligible requests that found no address or whose live probe failed.
    pub failures: u64,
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
    allocations: AllocationStats,
    limiter: L,
    // Keep each changed address until its transaction is durable.
    pending: BTreeSet<Ipv4Addr>,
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
            allocations: self.allocations,
            limiter: self.limiter.clone(),
            pending: self.pending.clone(),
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
pub enum Assign {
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
        if !crate::lease::CONFIGURED_LEASE_SECS.contains(&cfg.lease_secs.get()) {
            return Err(PoolError::Lease);
        }
        let subnet = cfg.subnet.cidr();
        let srv_ip = cfg.server_id.get();
        if subnet.contains(srv_ip) {
            if !subnet.contains_host(srv_ip) {
                return Err(PoolError::Host("server", cfg.server_id.address()));
            }
        } else if cfg.relays.is_empty() {
            return Err(PoolError::MissingRelay);
        }
        let span = cfg.checked_span()?;
        let extra_count = cfg.check_reservations(&cfg.reservations)?.extra_count;
        if span + extra_count > MAX_POOL_SIZE {
            return Err(PoolError::Capacity);
        }
        if !(1..=MAX_RELAY_HOPS).contains(&cfg.relay_hops) {
            return Err(PoolError::RelayHops);
        }
        for (i, relay) in cfg.relays.iter().enumerate() {
            let gateway = relay.gateway;
            if !subnet.contains_host(gateway.get()) || gateway == cfg.server_id.address() {
                return Err(PoolError::Host("relay gateway", gateway));
            }
            if cfg.relays[..i].contains(relay) {
                return Err(PoolError::DuplicateRelay(relay.source, gateway));
            }
        }
        cfg.check_relay_sources(&cfg.relays)?;
        let mut slots = Vec::with_capacity(span + extra_count);
        slots.resize(
            span,
            Slot {
                dynamic: !cfg.reservations_only,
                ..Slot::FREE
            },
        );
        let start = u32::from(cfg.pool_start.get());
        let range = cfg.dynamic_range();
        for &ip in &cfg.exclusions {
            if !range.contains(&ip) {
                return Err(PoolError::Exclusion(ip));
            }
            let idx = usize::try_from(u32::from(ip) - start).map_err(|_| PoolError::Capacity)?;
            slots[idx].dynamic = false;
        }
        let mut extra_reserved = Vec::with_capacity(extra_count);
        for &(m, ip) in &cfg.reservations {
            if range.contains(&ip.get()) {
                let idx = usize::try_from(u32::from(ip.get()) - start)
                    .map_err(|_| PoolError::Capacity)?;
                slots[idx].reserved_for = Some(m);
            } else {
                extra_reserved.push(ip.get());
                slots.push(Slot {
                    reserved_for: Some(m),
                    ..Slot::FREE
                });
            }
        }
        let dns_wire = cfg.dns_servers.iter().map(|ip| ip.get()).collect();
        let ntp_wire = cfg.ntp_servers.iter().map(|ip| ip.get()).collect();
        Ok(Self {
            id: PoolId::mint(),
            cfg,
            dns_wire,
            ntp_wire,
            start_u32: start,
            extra_reserved,
            withdrawn: BTreeMap::new(),
            slots,
            next_free: 0,
            allocations: AllocationStats::default(),
            limiter,
            pending: BTreeSet::new(),
            next_probe: ProbeId(NonZeroU64::MIN),
        })
    }
}

impl<L> Pool<L> {
    /// Read-only view of the validated pool configuration.
    #[must_use]
    pub fn config(&self) -> &PoolConfig {
        &self.cfg
    }

    /// Allocation counters since startup. These are independent of snapshots.
    #[must_use]
    pub fn allocation_stats(&self) -> AllocationStats {
        self.allocations
    }

    /// Every allocatable address and any outstanding claims held until expiry.
    pub fn addresses(&self, now: MonoTime) -> impl Iterator<Item = AddressView> + '_ {
        self.slot_views(now)
            .filter_map(|(visible, view)| visible.then_some(view))
    }

    // Keep physical indices stable for reloads, inventory cursors and names.
    fn slot_views(&self, now: MonoTime) -> impl Iterator<Item = (bool, AddressView)> + '_ {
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
            let visible = slot.assignable() || state != AddressState::Free;
            (
                visible,
                AddressView {
                    addr: self.ip_of(idx),
                    state,
                    holder: holder.map(|c| (c.mac, c.id)),
                    remaining: lifetime.map_or(Duration::ZERO, |l| l.remaining(now)),
                    reserved_for: slot.reserved_for,
                },
            )
        })
    }

    /// Clear the pending address set and report whether it contained changes.
    pub fn take_dirty(&mut self) -> bool {
        let changed = !self.pending.is_empty();
        self.pending.clear();
        changed
    }
}

// Verification-only oracle shared by the Kani proofs and the `server` fuzz
// target. The detached fuzz workspace explicitly enables the helpers.
#[cfg(any(test, kani, feature = "fuzz-support"))]
impl<L> Pool<L> {
    /// Global structural and security invariant `I(pool, now)`:
    /// 1. `next_free < slots.len() <= MAX_POOL_SIZE`.
    /// 2. Each slot's `reserved_for` is exactly the configured owner of its IP.
    /// 3. Every assignable slot is a valid host address distinct from the server,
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
            if (slot.assignable()
                && (ip == self.cfg.server_id.get()
                    || self.cfg.router.is_some_and(|router| router.get() == ip)
                    || self
                        .cfg
                        .relays
                        .iter()
                        .any(|r| r.gateway.get() == ip || r.source.get() == ip)
                    || self.cfg.exclusions.contains(&ip)))
                || !self.cfg.subnet.cidr().contains_host(ip)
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
                if !slot.open_to(&binding.client) {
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
        self.index_of(ip)
            .is_some_and(|i| self.slots[i].assignable())
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
