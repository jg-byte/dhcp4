// SPDX-License-Identifier: GPL-3.0-only

//! dhcp4d persistence and Linux event loop.

use crate::netlink::IfaceName;
use crate::server::{
    Action, Assign, Lease, LeaseStore, Lifetime, LocalRateLimiter, MonoTime, Pool, RateLimiter,
};
use crate::wire::{MessageType, Packet};
use std::io;
use std::time::Duration;

mod control;
mod names;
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

/// One socket and snapshot per interface. The first pool serves direct clients.
struct Lane<L = LocalRateLimiter> {
    iface: IfaceName,
    pools: Vec<Pool<L>>,
    names: names::ClientNames,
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
        Self {
            iface,
            pools,
            names: names::ClientNames::default(),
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
        self.names.prune(&self.pools, now);
        let slots = self.pools.iter_mut().flat_map(|pool| &mut pool.slots);
        let managed = slots
            .filter_map(|slot| {
                let expiry = match &slot.lease {
                    Lease::Bound(b) | Lease::Retired(b) => b.lifetime,
                    Lease::Quarantined(lifetime) => *lifetime,
                    _ => return None,
                };
                if expiry.passed(now) {
                    slot.lease = Lease::Free;
                    None
                } else {
                    Some(expiry)
                }
            })
            .min_by_key(|expiry| expiry.remaining(now));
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

    /// A client that acquired through a relay can renew or release by
    /// unicast. Its ciaddr selects a unique subnet on this interface.
    fn select_pool(&self, pkt: &Packet, origin: Origin, now: MonoTime) -> Option<usize> {
        if !pkt.giaddr.is_unspecified() {
            return self.pools.iter().position(|pool| {
                pool.config()
                    .admits_relay(origin.source, pkt.giaddr, origin.hops)
            });
        }
        if pkt.ciaddr.is_unspecified() || self.pools.len() == 1 {
            return Some(0);
        }
        let index = self.pools.iter().position(|pool| {
            let cfg = pool.config();
            super::is_valid_subnet_host(pkt.ciaddr, cfg.server_id.get(), cfg.subnet_mask)
        })?;
        if index == 0 {
            return Some(0);
        }
        if *origin.source.ip() != pkt.ciaddr
            || origin.source.port() != crate::wire::DHCP_CLIENT_PORT
            || origin.hops != 0
            || pkt.relay_agent_info.is_some()
            || pkt.requested_ip.is_some()
        {
            return None;
        }
        match pkt.msg_type {
            MessageType::Request if pkt.server_id.is_none() => {
                // A reservation alone must never bypass relay admission.
                let pool = &self.pools[index];
                let slot = &pool.slots[pool.index_of(pkt.ciaddr)?];
                let client = super::Client {
                    mac: pkt.mac,
                    id: pkt.client_id,
                };
                matches!(slot.active(now), Lease::Bound(b) if b.is(&client)).then_some(index)
            }
            // The pool checks the server and holder, including retired claims.
            MessageType::Release if pkt.server_id.is_some() => Some(index),
            MessageType::Inform if pkt.server_id.is_none() => Some(index),
            _ => None,
        }
    }

    fn handle<S: LeaseStore + ?Sized>(
        &mut self,
        (pkt, hostname): (&Packet, Option<&str>),
        origin: Origin,
        now: MonoTime,
        assign: Assign,
        store: Option<&mut S>,
        buf: &mut String,
    ) -> Option<(usize, Action)>
    where
        L: RateLimiter,
    {
        let pool = self.select_pool(pkt, origin, now)?;
        let renewal = self.names.renewal(&self.pools, pkt, now);
        let decision = self.pools[pool].decide(pkt, now, assign);
        let binding = self.names.prepare_ack(&self.pools[pool], decision, renewal);

        // RELEASE and DECLINE change the table even without a reply.
        // Never return a binding ACK before its snapshot is durable.
        if let Some(store) = store
            && !self.snapshot(now, store, buf, false)
            && pkt.msg_type == MessageType::Request
        {
            return None;
        }
        if let (Some(ip), Some(name)) = (binding, hostname) {
            self.names.record(&self.pools, pool, ip, pkt.mac, name);
        }
        decision.map(|d| (pool, self.pools[pool].respond(d, pkt)))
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
