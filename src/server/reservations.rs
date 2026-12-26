// SPDX-License-Identifier: GPL-3.0-only

//! Validate a replacement against live state before changing any pool.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use super::{AddressState, MonoTime, Pool, PoolError, Slot, UnicastIpv4};

/// Why a reservation update could not be applied. No client identifiers.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReservationError {
    /// Invalid configuration, checked exactly as at startup.
    #[error(transparent)]
    Invalid(#[from] PoolError),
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

pub(super) struct Plan {
    reservations: Vec<([u8; 6], UnicastIpv4)>,
    slots: Vec<Slot>,
    pub(super) extra: Vec<Ipv4Addr>,
}

impl<L> Pool<L> {
    /// Replace this pool's reservations without cancelling probes, offers,
    /// leases or quarantines. Existing budgets and probe IDs survive.
    ///
    /// # Errors
    ///
    /// Invalid or conflicting changes leave the pool unchanged.
    pub fn replace_reservations(
        &mut self,
        reservations: Vec<([u8; 6], UnicastIpv4)>,
        now: MonoTime,
    ) -> Result<(), ReservationError> {
        let plan = self.prepare_reservations(reservations, now)?;
        self.apply_reservations(plan);
        Ok(())
    }

    pub(super) fn prepare_reservations(
        &self,
        reservations: Vec<([u8; 6], UnicastIpv4)>,
        now: MonoTime,
    ) -> Result<Plan, ReservationError> {
        let (mut slots, extra) = self.cfg.layout(&reservations)?;
        for &address in &extra {
            if let Some(claim) = self.withdrawn.get(&address)
                && !claim.lifetime.passed(now)
            {
                return Err(ReservationError::Conflict {
                    address,
                    state: AddressState::Quarantined,
                    remaining: claim.lifetime.remaining(now),
                });
            }
        }
        let span = slots.len() - extra.len();
        let outside: BTreeMap<_, _> = extra.iter().copied().zip(span..).collect();
        let by_mac: BTreeMap<_, _> = reservations.iter().copied().collect();

        // Dynamic slots keep their indices. Extra addresses can move when
        // the file is reordered, so carry their claims by address.
        for (i, view) in self.addresses(now).enumerate() {
            if view.state == AddressState::Free {
                continue;
            }
            let conflict = ReservationError::Conflict {
                address: view.addr,
                state: view.state,
                remaining: view.remaining,
            };
            let dest = if i < span {
                i
            } else if let Some(&idx) = outside.get(&view.addr) {
                idx
            } else {
                return Err(conflict);
            };
            let owner = slots[dest].reserved_for;
            let displaced = match view.holder {
                Some((mac, _)) => {
                    owner.is_some_and(|m| m != mac)
                        || by_mac.get(&mac).is_some_and(|ip| ip.get() != view.addr)
                }
                // Includes retired leases. Never reveal the former holder.
                None => view.reserved_for != owner,
            };
            if displaced {
                return Err(conflict);
            }
            slots[dest].lease = self.slots[i].lease;
        }
        Ok(Plan {
            reservations,
            slots,
            extra,
        })
    }

    pub(super) fn apply_reservations(&mut self, plan: Plan) {
        // Validation ruled out live holds. Forget expired entries even if
        // this update precedes the next idle sweep.
        for ip in &plan.extra {
            self.withdrawn.remove(ip);
        }
        self.cfg.reservations = plan.reservations;
        self.slots = plan.slots;
        self.extra_reserved = plan.extra;
        self.next_free %= self.slots.len();
    }
}
