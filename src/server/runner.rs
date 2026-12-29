// SPDX-License-Identifier: GPL-3.0-only

//! Per-interface lease state and the Linux event loop.

use super::protocol::route;
use super::transaction::{Staged, Target};
use crate::netlink::IfaceName;
use crate::server::{
    Action, Assign, LeaseBatch, LeaseChange, LeaseRecord, LeaseState, LeaseStore, Lifetime,
    LocalRateLimiter, MonoTime, Origin, Pool, RateLimiter,
};
use crate::wire::Packet;
use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

#[cfg(any(target_os = "linux", test))]
mod control;
mod engine;
mod names;
mod probes;
#[cfg(any(target_os = "linux", test))]
mod reservations;

pub use engine::{ProbeRequest, ReplyDatagram, Server, ServerAction};

/// A claim outside every configured pool still protects its address if the
/// subnet returns. Only expiry can change it while this configuration runs.
#[derive(Debug)]
struct DetachedLease {
    address: Ipv4Addr,
    state: LeaseState,
    lifetime: Lifetime,
}

impl DetachedLease {
    fn record(&self, now: MonoTime) -> Option<LeaseRecord> {
        let remaining = self.lifetime.remaining(now);
        (!remaining.is_zero()).then_some(LeaseRecord {
            address: self.address,
            state: self.state,
            remaining,
        })
    }
}

/// Restore the configured pools and return the rest of the interface's claims.
fn load_leases<L, S: LeaseStore + ?Sized>(
    store: &mut S,
    iface: &IfaceName,
    pools: &mut [Pool<L>],
) -> io::Result<Vec<DetachedLease>> {
    let mut records = store.load(iface)?;
    let mut detached = Vec::new();
    // Recheck the current policy, giving live grants precedence over earlier
    // reservations for the same client, independently of database row order.
    records.sort_by_key(|r| matches!(r.state, LeaseState::Retired(_)));
    let now = MonoTime::default();
    for record in records {
        let Some(pool) = pools.iter_mut().find(|p| p.can_restore(record.address)) else {
            detached.push(DetachedLease {
                address: record.address,
                state: record.state,
                lifetime: Lifetime::new(now, record.remaining),
            });
            continue;
        };
        if pool.restore_record(&record, now)
            && pool
                .record(record.address, now)
                .is_some_and(|r| r.state != record.state)
        {
            // Persist policy changes before another grant takes precedence.
            pool.pending.insert(record.address);
        }
    }
    Ok(detached)
}

/// How long to wait before retrying a failed lease commit.
const COMMIT_RETRY: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommitMode {
    /// Save pending changes and expirations, respecting retry backoff.
    IfDue,
    /// Write even a clean table and retry failed commits immediately.
    Flush,
}

/// Keep the sender and relay hops with the packet they describe.
struct Incoming<'a> {
    packet: Packet,
    hostname: Option<&'a str>,
    origin: Origin,
}

impl<'a> Incoming<'a> {
    fn decode(
        bytes: &'a [u8],
        source: std::net::SocketAddrV4,
    ) -> Result<Self, crate::wire::DecodeError> {
        let (packet, hostname) = crate::wire::decode_server(bytes)?;
        // RFC 2131 section 2 places hops in the fourth byte of the header.
        Ok(Self {
            packet,
            hostname,
            origin: Origin {
                source,
                hops: bytes[3],
            },
        })
    }
}

/// One persistence transaction per interface. Only the first pool may serve the local link.
struct Lane<L = LocalRateLimiter> {
    iface: IfaceName,
    pools: Vec<Pool<L>>,
    names: names::ClientNames,
    staged: Staged,
    detached: Vec<DetachedLease>,
    /// First saved lease or quarantine to expire, even on an idle network.
    expiry: Option<Lifetime>,
    /// When the latest commit failed, if it did.
    failed_at: Option<MonoTime>,
    save_error: Option<io::Error>,
    /// Successful and failed commits since start.
    saves: u64,
    saves_failed: u64,
}

impl<L> Lane<L> {
    fn new(iface: IfaceName, pools: Vec<Pool<L>>) -> Self {
        Self {
            iface,
            pools,
            names: names::ClientNames::default(),
            staged: Staged::default(),
            detached: Vec::new(),
            failed_at: None,
            save_error: None,
            expiry: None,
            saves: 0,
            saves_failed: 0,
        }
    }

    fn restore<S: LeaseStore + ?Sized>(&mut self, store: &mut S) -> io::Result<()> {
        self.detached = load_leases(store, &self.iface, &mut self.pools)?;
        self.prune(MonoTime::default());
        Ok(())
    }

    /// Drop expired slot contents and cache the next expiry. Recompute only
    /// when the table changes, never by scanning the slots on every poll.
    fn prune(&mut self, now: MonoTime) {
        self.names.prune(&self.pools, now);
        self.expiry = self
            .pools
            .iter_mut()
            .filter_map(|pool| pool.prune_expired(now))
            .chain(self.detached.iter().map(|lease| lease.lifetime))
            .min_by_key(|expiry| expiry.remaining(now));
    }

    /// A failed save takes precedence over an already expired deadline.
    fn maintenance_in(&self, now: MonoTime) -> Option<Duration> {
        self.retry_in(now).or_else(|| {
            if self.pools.iter().any(|pool| !pool.pending.is_empty()) {
                Some(Duration::ZERO)
            } else {
                self.expiry.map(|expiry| expiry.remaining(now))
            }
        })
    }

    /// Time until a failed commit should be retried, if one failed.
    fn retry_in(&self, now: MonoTime) -> Option<Duration> {
        self.failed_at
            .map(|failed| COMMIT_RETRY.saturating_sub(now.saturating_duration_since(failed)))
    }

    /// Let the store consume either view without materializing the other.
    fn write_leases<S: LeaseStore + ?Sized>(&self, now: MonoTime, store: &mut S) -> io::Result<()> {
        let expired = self
            .detached
            .iter()
            .filter(|lease| lease.lifetime.passed(now));
        let mut changes = self
            .pools
            .iter()
            .flat_map(|pool| pool.changes(now, &self.staged))
            .chain(expired.map(|lease| LeaseChange::Delete(lease.address)));
        let mut snapshot = self
            .pools
            .iter()
            .flat_map(|pool| pool.records_with(now, Some(&self.staged)))
            .chain(self.detached.iter().filter_map(|lease| lease.record(now)));
        store.commit(
            &self.iface,
            LeaseBatch {
                changes: &mut changes,
                snapshot: &mut snapshot,
            },
        )
    }

    /// Return false while a commit is unconfirmed, including during backoff.
    fn commit_leases<S: LeaseStore + ?Sized>(
        &mut self,
        now: MonoTime,
        store: &mut S,
        mode: CommitMode,
    ) -> bool {
        if mode == CommitMode::IfDue && self.maintenance_in(now) != Some(Duration::ZERO) {
            return self.failed_at.is_none();
        }
        if self.expiry.is_some_and(|expiry| expiry.passed(now)) {
            for pool in &mut self.pools {
                pool.mark_expired(now);
            }
        }
        self.save_error = self.write_leases(now, store).err();
        if self.save_error.is_some() {
            self.failed_at = Some(now);
            self.saves_failed += 1;
            return false;
        }
        self.failed_at = None;
        self.staged.publish(&mut self.pools);
        self.detached.retain(|lease| !lease.lifetime.passed(now));
        self.prune(now);
        self.saves += 1;
        for pool in &mut self.pools {
            pool.take_dirty();
        }
        true
    }

    fn handle<S: LeaseStore + ?Sized>(
        &mut self,
        (pkt, hostname): (&Packet, Option<&str>),
        origin: Origin,
        now: MonoTime,
        assign: Assign,
        mut store: Option<&mut S>,
    ) -> Option<(usize, Action)>
    where
        L: RateLimiter,
    {
        // A backend may have committed even when it reported an error.
        // Reconcile that batch before making any further allocation decision.
        if let Some(store) = store.as_deref_mut()
            && (self.failed_at.is_some() || self.expiry.is_some_and(|expiry| expiry.passed(now)))
            && !self.commit_leases(now, store, CommitMode::IfDue)
        {
            return None;
        }
        let renewal = self.names.renewal(&self.pools, pkt, now);
        let (pool, request) = route(&mut self.pools, pkt, origin, now)?;
        let decision = if let Some(store) = store {
            let decision = request.decide_into(assign, Target::Transaction(&mut self.staged));
            if !self.commit_leases(now, store, CommitMode::IfDue) {
                return None;
            }
            decision
        } else {
            request.decide(assign)
        };
        let binding = self.names.prepare_ack(&self.pools[pool], decision, renewal);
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
