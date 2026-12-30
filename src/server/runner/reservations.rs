// SPDX-License-Identifier: GPL-3.0-only

//! Stage a batch of reservation changes against one instant of server state.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use serde::Deserialize;

use super::Lane;
use crate::config::Object;
use crate::control::reload::{MAX_LEN, Outcome, POOL_COUNT, PoolTarget, ReloadError};
use crate::lease::{Ipv4Cidr, UnicastIpv4};
use crate::netlink::IfaceName;
use crate::server::clock::whole_secs_rounded_up;
use crate::server::spec::ReservationList;
use crate::server::{MonoTime, PoolError, ReservationError};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reload {
    pools: Vec<Object<Replacement>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replacement {
    iface: IfaceName,
    server: UnicastIpv4,
    cidr: Option<Ipv4Cidr>,
    // Mandatory, even for an explicit clear.
    reservations: ReservationList,
}

impl PoolTarget {
    fn rejected(self, error: &ReservationError) -> ReloadError {
        match error {
            ReservationError::RequiresRestart => ReloadError::RequiresRestart(self),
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
    pub(super) fn decode(payload: &[u8]) -> Result<Self, ReloadError> {
        if payload.is_empty() || payload.len() > MAX_LEN {
            return Err(ReloadError::InvalidLength);
        }
        serde_json::from_slice(payload)
            .map(|Object(batch)| batch)
            .map_err(|_| ReloadError::Malformed)
    }

    pub(super) fn apply<L>(self, lanes: &mut [Lane<L>], now: MonoTime) -> Outcome {
        let count = self.pools.len();
        if !POOL_COUNT.contains(&count) {
            return Err(ReloadError::PoolCount);
        }
        let mut plans = BTreeMap::new();
        for Object(change) in self.pools {
            let target = PoolTarget {
                interface: change.iface,
                server: change.server,
                cidr: change.cidr,
            };
            let unknown = ReloadError::UnknownPool(target);
            let lane = lanes
                .iter()
                .position(|l| l.iface == change.iface)
                .ok_or(unknown)?;
            let link = &lanes[lane];
            if link.failed_at.is_some() {
                return Err(ReloadError::StorageUnavailable(target));
            }
            let mut matches = link.pools.iter().enumerate().filter(|(_, pool)| {
                let cfg = pool.config();
                cfg.server_id.address() == change.server
                    && change.cidr.is_none_or(|cidr| cfg.subnet.cidr() == cidr)
            });
            let (at, pool) = matches.next().ok_or(unknown)?;
            if matches.next().is_some() {
                return Err(ReloadError::AmbiguousPool(target));
            }
            let Entry::Vacant(entry) = plans.entry((lane, at)) else {
                return Err(ReloadError::DuplicatePool(target));
            };
            let entries = change
                .reservations
                .resolve()
                .map_err(|_| ReloadError::InvalidMac(target))?;
            let plan = pool
                .prepare_reservations(entries, now)
                .map_err(|error| target.rejected(&error))?;
            entry.insert(plan);
        }
        // No fallible operations or DHCP dispatch between validation and commit.
        for ((lane, at), plan) in plans {
            lanes[lane].pools[at].apply_reservations(plan);
        }
        Ok(count)
    }
}
