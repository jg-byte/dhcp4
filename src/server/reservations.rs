// SPDX-License-Identifier: GPL-3.0-only

//! Reservation policy for a fixed set of DHCP addresses.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use super::{AddressState, MAX_POOL_SIZE, MonoTime, Pool, PoolConfig, PoolError};
use crate::lease::UnicastIpv4;
use crate::wire::{InvalidUnicastMac, UnicastMac};

/// A hardware address and the IPv4 address reserved for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation {
    /// The unicast hardware address that may claim this address.
    pub mac: UnicastMac,
    /// The address to offer to this client.
    pub ip: UnicastIpv4,
}

impl Reservation {
    /// Validate a hardware address received as six octets. The pool checks
    /// subnet membership and uniqueness when it accepts the reservation list.
    pub fn try_new(mac: [u8; 6], ip: UnicastIpv4) -> Result<Self, InvalidUnicastMac> {
        Ok(Self {
            mac: mac.try_into()?,
            ip,
        })
    }
}

/// Why a reservation update could not be applied. No client identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReservationError {
    /// Invalid configuration, checked exactly as at startup.
    #[error(transparent)]
    Invalid(#[from] PoolError),
    /// Only reservations inside the dynamic range can change while running.
    #[error("changing a reservation outside the dynamic range requires a restart")]
    RequiresRestart,
    /// Applying the new policy would displace an existing claim.
    #[error("{address} is {state:?} for another {remaining:?}")]
    Conflict {
        /// Address whose current claim prevents the change.
        address: Ipv4Addr,
        /// Probing, offered, bound, or quarantined.
        state: AddressState,
        /// Time left on this claim, which a renewal may extend.
        remaining: Duration,
    },
}

// Both startup and reload need unique addresses and owners. Reuse the
// validation indexes to check live claims in both directions.
#[derive(Default)]
pub(super) struct ReservationIndex {
    by_ip: BTreeMap<Ipv4Addr, [u8; 6]>,
    by_mac: BTreeMap<[u8; 6], Ipv4Addr>,
    pub(super) extra_count: usize,
}

impl PoolConfig {
    pub(super) fn check_reservations(
        &self,
        reservations: &[Reservation],
    ) -> Result<ReservationIndex, PoolError> {
        if reservations.len() > MAX_POOL_SIZE {
            return Err(PoolError::Capacity);
        }
        let range = self.dynamic_range();
        let mut index = ReservationIndex::default();
        for &Reservation { mac, ip } in reservations {
            let mac = mac.get();
            if ip == self.server_id.address()
                || self.exclusions.contains(&ip.get())
                || !self.subnet.cidr().contains_host(ip.get())
            {
                return Err(PoolError::Host("reservation", ip));
            }
            if index.by_mac.insert(mac, ip.get()).is_some()
                || index.by_ip.insert(ip.get(), mac).is_some()
            {
                return Err(PoolError::DuplicateReservation(ip));
            }
            if !range.contains(&ip.get()) {
                index.extra_count += 1;
            }
        }
        let gateways = self
            .router
            .into_iter()
            .chain(self.relays.iter().map(|r| r.gateway));
        for ip in gateways {
            // Check the proposed reservations, which can differ from the live list.
            if self.has_dynamic_slot(ip.get()) || index.by_ip.contains_key(&ip.get()) {
                return Err(PoolError::IncludesGateway(ip));
            }
        }
        Ok(index)
    }
}

pub(super) struct ReservationPlan {
    reservations: Vec<Reservation>,
    changes: Vec<(usize, Option<[u8; 6]>)>,
}

impl<L> Pool<L> {
    /// Replace the complete list of reservations. Include any reservations
    /// outside the dynamic range unchanged. Input order is immaterial.
    ///
    /// # Errors
    ///
    /// Invalid, conflicting or out-of-range changes leave the pool unchanged.
    pub fn set_reservations(
        &mut self,
        reservations: Vec<Reservation>,
        now: MonoTime,
    ) -> Result<(), ReservationError> {
        let plan = self.prepare_reservations(reservations, now)?;
        self.apply_reservations(plan);
        Ok(())
    }

    pub(super) fn prepare_reservations(
        &self,
        mut reservations: Vec<Reservation>,
        now: MonoTime,
    ) -> Result<ReservationPlan, ReservationError> {
        let index = self.cfg.check_reservations(&reservations)?;
        let span = self.slots.len() - self.extra_reserved.len();
        if index.extra_count != self.extra_reserved.len() {
            return Err(ReservationError::RequiresRestart);
        }
        let mut changes = Vec::new();
        let slots = self.slot_views(now).enumerate();
        for (i, (_, view)) in slots {
            let owner = index.by_ip.get(&view.addr).copied();
            if i >= span && owner != view.reserved_for {
                return Err(ReservationError::RequiresRestart);
            }
            // Even an unchanged slot can have a holder newly reserved elsewhere.
            let conflict = match view.holder {
                Some((mac, _)) => {
                    (self.cfg.reservations_only && owner.is_none())
                        || owner.is_some_and(|m| m != mac)
                        || index.by_mac.get(&mac).is_some_and(|&ip| ip != view.addr)
                }
                None => view.state != AddressState::Free && owner != view.reserved_for,
            };
            if conflict {
                return Err(ReservationError::Conflict {
                    address: view.addr,
                    state: view.state,
                    remaining: view.remaining,
                });
            }
            if owner != view.reserved_for {
                changes.push((i, owner));
            }
        }

        // Keep allocatable() and inventory cursors in the original slot order.
        let range = self.cfg.dynamic_range();
        reservations.retain(|entry| range.contains(&entry.ip.get()));
        reservations.extend(
            self.cfg
                .reservations
                .iter()
                .copied()
                .filter(|entry| !range.contains(&entry.ip.get())),
        );
        Ok(ReservationPlan {
            reservations,
            changes,
        })
    }

    pub(super) fn apply_reservations(&mut self, plan: ReservationPlan) {
        for (i, owner) in plan.changes {
            self.slots[i].reserved_for = owner;
        }
        self.cfg.reservations = plan.reservations;
    }
}
