// SPDX-License-Identifier: GPL-3.0-only

//! dhcp4d persistence and Linux event loop.

use crate::arp::engine::Allowed;
use crate::netlink::IfaceName;
use crate::server::{
    Action, Assign, Lease, LeaseStore, Lifetime, LocalRateLimiter, MonoTime, Pool, RateLimiter,
    Slot,
};
use crate::wire::{MessageType, Packet};
use std::io;
use std::time::Duration;

mod control;
mod probes;
mod reservations;

/// Load the table saved for `iface` into each of its pools.
fn load_leases<L, S: LeaseStore + ?Sized>(
    store: &mut S,
    iface: &IfaceName,
    pools: &mut [Pool<L>],
) -> io::Result<()> {
    if let Some(saved) = store.load(iface)? {
        for pool in pools {
            pool.load_leases_aged(&saved.text, MonoTime::default(), saved.age);
        }
    }
    Ok(())
}

/// How long to wait before retrying a lease snapshot that failed to save.
const SNAPSHOT_RETRY: Duration = Duration::from_secs(5);

/// Where a request came from: its sender, and the relay hops it counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Origin {
    source: std::net::SocketAddrV4,
    hops: u8,
}

/// Clear expired entries selected by `lifetime` and return the next deadline.
/// Saved leases and provisional names have independent wakeups because only
/// the former need a snapshot.
fn prune_slots<'a>(
    slots: impl Iterator<Item = &'a mut Slot>,
    now: MonoTime,
    lifetime: impl Fn(&Lease) -> Option<Lifetime>,
) -> Option<Lifetime> {
    slots
        .filter_map(|slot| {
            let expiry = lifetime(&slot.lease)?;
            if expiry.passed(now) {
                slot.lease = Lease::Free;
                None
            } else {
                Some(expiry)
            }
        })
        .min_by_key(|expiry| expiry.remaining(now))
}

/// One socket and snapshot per interface. The first pool serves direct clients.
struct Lane<L = LocalRateLimiter> {
    iface: IfaceName,
    pools: Vec<Pool<L>>,
    /// The helper is authorized against the direct pool at startup, before reloads.
    probe_scope: Allowed,
    /// First saved lease or quarantine to expire, even on an idle network.
    expiry: Option<Lifetime>,
    /// When the latest snapshot failed to save, if it did.
    failed_at: Option<MonoTime>,
    /// Snapshots saved and failed since start.
    saves: u64,
    saves_failed: u64,
}

impl<L> Lane<L> {
    fn new(iface: IfaceName, pools: Vec<Pool<L>>) -> Self {
        let probe_scope = pools.first().map_or_else(Allowed::default, |pool| {
            Allowed::new(pool.config().allocatable())
        });
        Self {
            iface,
            pools,
            probe_scope,
            failed_at: None,
            expiry: None,
            saves: 0,
            saves_failed: 0,
        }
    }

    fn restore<S: LeaseStore + ?Sized>(&mut self, store: &mut S) -> io::Result<()> {
        load_leases(store, &self.iface, &mut self.pools)?;
        self.prune(MonoTime::default());
        Ok(())
    }

    /// Drop expired slot contents and cache the next expiry. Recompute only
    /// when the table changes, never by scanning the slots on every poll.
    fn prune(&mut self, now: MonoTime) {
        let slots = self.pools.iter_mut().flat_map(|pool| &mut pool.slots);
        let managed = prune_slots(slots, now, |lease| match lease {
            Lease::Bound(b) | Lease::Retired(b) => Some(b.lifetime),
            Lease::Quarantined(lifetime) => Some(*lifetime),
            _ => None,
        });
        let withdrawn = self.pools.iter_mut().flat_map(|pool| {
            pool.withdrawn
                .retain(|_, claim| !claim.lifetime.passed(now));
            pool.withdrawn.values().map(|claim| claim.lifetime)
        });
        self.expiry = managed
            .into_iter()
            .chain(withdrawn)
            .min_by_key(|expiry| expiry.remaining(now));
    }

    // Provisional labels may come solely from DISCOVER. Sweep their
    // short-lived holds without triggering a lease file write.
    fn pending_names_in(&self, now: MonoTime) -> Option<Duration> {
        self.pools
            .iter()
            .filter_map(|pool| pool.pending_name_expiry)
            .map(|expiry| expiry.remaining(now))
            .min()
    }

    fn prune_pending_names(&mut self, now: MonoTime) {
        for pool in &mut self.pools {
            if pool
                .pending_name_expiry
                .is_some_and(|expiry| expiry.passed(now))
            {
                pool.pending_name_expiry = prune_slots(pool.slots.iter_mut(), now, |lease| {
                    let binding = match lease {
                        Lease::Probing(p) => &p.binding,
                        Lease::Offered(b) => b,
                        _ => return None,
                    };
                    binding.hostname.map(|_| binding.lifetime)
                });
            }
        }
    }

    /// A failed save takes precedence over an already expired deadline.
    fn maintenance_in(&self, now: MonoTime) -> Option<Duration> {
        self.retry_in(now).or_else(|| {
            if self.pools.iter().any(|pool| pool.dirty) {
                Some(Duration::ZERO)
            } else {
                self.expiry.map(|expiry| expiry.remaining(now))
            }
        })
    }

    /// Time until a failed snapshot should be retried, if one failed.
    fn retry_in(&self, now: MonoTime) -> Option<Duration> {
        self.failed_at
            .map(|failed| SNAPSHOT_RETRY.saturating_sub(now.saturating_duration_since(failed)))
    }

    /// Save this interface's table to `store` if it changed, or if `force`.
    /// After a failed save, waits [`SNAPSHOT_RETRY`] unless forced.
    fn snapshot<S: LeaseStore + ?Sized>(
        &mut self,
        now: MonoTime,
        store: &mut S,
        buf: &mut String,
        force: bool,
    ) -> bool {
        if !force && self.retry_in(now).is_some_and(|wait| !wait.is_zero()) {
            return false;
        }
        if !force && self.maintenance_in(now) != Some(Duration::ZERO) {
            return true;
        }
        self.prune(now);
        buf.clear();
        for pool in &self.pools {
            pool.append_leases_into(now, buf);
        }
        let saved = store
            .save(&self.iface, buf)
            .inspect_err(|e| eprintln!("dhcp4d: {}: saving leases: {e}", self.iface))
            .is_ok();
        buf.clear();
        if saved {
            self.saves += 1;
            for pool in &mut self.pools {
                pool.take_dirty();
            }
        } else {
            self.saves_failed += 1;
        }
        self.failed_at = (!saved).then_some(now);
        saved
    }

    /// Direct clients use the first pool. A relayed request can only
    /// select a pool on the receiving interface that admits the relay.
    fn select_pool(&self, pkt: &Packet, origin: Origin) -> Option<usize> {
        if pkt.giaddr.is_unspecified() {
            return Some(0);
        }
        self.pools.iter().position(|pool| {
            pool.config()
                .admits_relay(origin.source, pkt.giaddr, origin.hops)
        })
    }

    fn handle<S: LeaseStore + ?Sized>(
        &mut self,
        pkt: &Packet,
        origin: Origin,
        now: MonoTime,
        assign: Assign,
        store: Option<&mut S>,
        buf: &mut String,
    ) -> Option<(usize, Action)>
    where
        L: RateLimiter,
    {
        let pool = self.select_pool(pkt, origin)?;
        let action = self.pools[pool].dispatch(pkt, now, assign);

        // RELEASE and DECLINE change the table even without a reply.
        // Never return a binding ACK before its snapshot is durable.
        if let Some(store) = store
            && !self.snapshot(now, store, buf, false)
            && pkt.msg_type == MessageType::Request
        {
            return None;
        }
        action.map(|action| (pool, action))
    }
}

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{run_with, run_with_lease_store};

/// Run from process arguments. Library callers can use [`run_with`] directly.
#[cfg(target_os = "linux")]
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    match crate::cli::server_service()? {
        Some((options, identity)) => linux::run_as(options, identity),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests;
