// SPDX-License-Identifier: GPL-3.0-only

//! A persistent interface has one writer. A proposed slot replaces the live
//! slot only in the store's view, until the entire batch is durable.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use super::{Lease, Pool};

/// Pools on one interface have disjoint subnets, so each address identifies
/// one slot or one withdrawn claim. Free represents a deletion in both cases.
#[derive(Default)]
pub(super) struct Staged(BTreeMap<Ipv4Addr, Lease>);

impl Staged {
    pub(super) fn get(&self, ip: Ipv4Addr) -> Option<&Lease> {
        self.0.get(&ip)
    }

    /// Called under the server's exclusive borrow after a successful commit.
    /// Configuration changes are excluded while a transaction is pending.
    pub(super) fn publish<L>(&mut self, pools: &mut [Pool<L>]) {
        for pool in pools {
            for ip in &pool.pending {
                if let Some(lease) = self.0.remove(ip) {
                    if let Some(slot) = pool.index_of(*ip) {
                        pool.slots[slot].lease = lease;
                    } else {
                        debug_assert_eq!(lease, Lease::Free);
                        pool.withdrawn.remove(ip);
                    }
                }
            }
        }
        debug_assert!(self.0.is_empty());
    }
}

/// Standalone pools and memory-only servers publish immediately.
pub(super) enum Target<'transaction> {
    Live,
    Transaction(&'transaction mut Staged),
}

impl Target<'_> {
    pub(super) fn set<L>(&mut self, pool: &mut Pool<L>, index: usize, next: &Lease) {
        let ip = pool.ip_of(index);
        pool.pending.insert(ip);
        match self {
            Self::Live => pool.slots[index].lease = *next,
            Self::Transaction(staged) => {
                staged.0.insert(ip, *next);
            }
        }
    }

    pub(super) fn release_withdrawn<L>(&mut self, pool: &mut Pool<L>, ip: Ipv4Addr) {
        pool.pending.insert(ip);
        match self {
            Self::Live => {
                pool.withdrawn.remove(&ip);
            }
            Self::Transaction(staged) => {
                staged.0.insert(ip, Lease::Free);
            }
        }
    }
}
