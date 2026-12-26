// SPDX-License-Identifier: GPL-3.0-only

//! Stage a batch of reservation changes against one instant of server state.

use std::collections::{BTreeMap, btree_map::Entry};

use serde::Deserialize;

use super::{IfaceName, Lane, MonoTime};
use crate::control::{PoolTarget, RELOAD_POOLS, ReloadError};
use crate::lease::UnicastIpv4;
use crate::server::{
    PoolError, ReservationError, clock::whole_secs_rounded_up, spec::ReservationList,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reload {
    pools: Vec<Replacement>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replacement {
    iface: IfaceName,
    server: UnicastIpv4,
    // Mandatory, even for an explicit clear.
    reservations: ReservationList,
}

impl PoolTarget {
    fn rejected(self, error: &ReservationError) -> ReloadError {
        match error {
            ReservationError::Conflict {
                address,
                state,
                remaining,
            } => ReloadError::Conflict {
                pool: self,
                address: *address,
                state: *state,
                remaining_seconds: whole_secs_rounded_up(*remaining),
            },
            ReservationError::Invalid(PoolError::DuplicateReservation(ip)) => {
                ReloadError::DuplicateReservation {
                    pool: self,
                    address: ip.get(),
                }
            }
            ReservationError::Invalid(PoolError::IncludesGateway(ip) | PoolError::Host(_, ip)) => {
                ReloadError::InvalidAddress {
                    pool: self,
                    address: ip.get(),
                }
            }
            ReservationError::Invalid(_) => ReloadError::InvalidPool(self),
        }
    }
}

impl Reload {
    pub(super) fn apply<L>(
        self,
        lanes: &mut [Lane<L>],
        probing: bool,
        now: MonoTime,
    ) -> Result<usize, ReloadError> {
        // Bound staging memory even for tiny requests clearing large pools.
        let count = self.pools.len();
        if !RELOAD_POOLS.contains(&count) {
            return Err(ReloadError::PoolCount);
        }
        let mut plans = BTreeMap::new();
        for change in self.pools {
            let target = PoolTarget {
                interface: change.iface,
                server: change.server,
            };
            let unknown = ReloadError::UnknownPool(target);
            let lane = lanes
                .iter()
                .position(|l| l.iface == change.iface)
                .ok_or(unknown)?;
            let link = &lanes[lane];
            let at = link
                .pools
                .iter()
                .position(|p| p.config().server_id == change.server)
                .ok_or(unknown)?;
            let Entry::Vacant(entry) = plans.entry((lane, at)) else {
                return Err(ReloadError::DuplicatePool(target));
            };
            let entries = change
                .reservations
                .resolve()
                .map_err(|_| ReloadError::InvalidMac(target))?;
            let plan = link.pools[at]
                .prepare_reservations(entries, now)
                .map_err(|error| target.rejected(&error))?;
            // The direct pool keeps the helper's startup scope even while disconnected.
            if probing && at == 0 && plan.extra.iter().any(|&ip| !link.probe_scope.contains(ip)) {
                return Err(ReloadError::RequiresRestart(target));
            }
            entry.insert(plan);
        }
        // No fallible operations or DHCP dispatch between validation and commit.
        for ((lane, at), plan) in plans {
            lanes[lane].pools[at].apply_reservations(plan);
        }
        Ok(count)
    }
}
