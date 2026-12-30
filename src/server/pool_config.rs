// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::ops::RangeInclusive;
use std::time::Duration;

use super::{ClientSubnet, Reservation, ServerIdentifier};
use crate::lease::{MAX_LEASE_SECS, MIN_LEASE_SECS, UnicastIpv4};
use crate::wire::{DnrOption, DomainName, Mtu};

/// Maximum dynamic pool size (supports up to a `/20` subnet).
pub const MAX_POOL_SIZE: usize = 4096;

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
    pub(super) fn has_dynamic_slot(&self, ip: Ipv4Addr) -> bool {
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

    pub(super) fn dynamic_range(&self) -> RangeInclusive<Ipv4Addr> {
        self.pool_start.get()..=self.pool_end.get()
    }

    pub(super) fn checked_span(&self) -> Result<usize, PoolError> {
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
        let interior_addresses = (start..end).skip(1).map(Ipv4Addr::from);
        for ip in interior_addresses {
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
