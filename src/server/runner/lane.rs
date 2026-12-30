// SPDX-License-Identifier: GPL-3.0-only

//! One transaction per receiving interface, including any remote subnets.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use super::names;
use crate::netlink::IfaceName;
use crate::server::transaction::{Staged, Target};
use crate::server::{
    Action, Assign, LeaseBatch, LeaseChange, LeaseRecord, LeaseState, LeaseStore, Lifetime,
    LocalRateLimiter, MonoTime, Origin, Pool, RateLimiter, protocol,
};
use crate::wire::{DecodeError, Packet};

/// A claim outside every configured pool still protects its address if the
/// subnet returns. Only expiry can change it while this configuration runs.
#[derive(Debug)]
pub(super) struct DetachedLease {
    address: Ipv4Addr,
    state: LeaseState,
    lifetime: Lifetime,
}

impl DetachedLease {
    fn record(&self, now: MonoTime) -> Option<LeaseRecord> {
        LeaseRecord::live(self.address, &self.state, self.lifetime, now)
    }
}

/// Restore the configured pools and return the rest of the interface's claims.
pub(super) fn load_leases<L, S: LeaseStore + ?Sized>(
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
pub(super) const COMMIT_RETRY: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CommitMode {
    /// Save pending changes and expirations, respecting retry backoff.
    IfDue,
    /// Write even a clean table and retry failed commits immediately.
    Flush,
}

/// Keep the sender and relay hops with the packet they describe.
pub(super) struct Incoming<'packet> {
    pub(super) packet: Packet,
    pub(super) hostname: Option<&'packet str>,
    pub(super) origin: Origin,
}

impl<'packet> Incoming<'packet> {
    pub(super) fn decode(bytes: &'packet [u8], source: SocketAddrV4) -> Result<Self, DecodeError> {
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

/// One persistence transaction per interface. A lane without pools only
/// maintains saved leases. Otherwise the first pool may serve the local link.
pub(super) struct Lane<L = LocalRateLimiter> {
    pub(super) iface: IfaceName,
    pub(super) pools: Vec<Pool<L>>,
    pub(super) names: names::ClientNames,
    pub(super) staged: Staged,
    detached: Vec<DetachedLease>,
    /// First saved lease or quarantine to expire, even on an idle network.
    pub(super) expiry: Option<Lifetime>,
    /// When the latest commit failed, if it did.
    pub(super) failed_at: Option<MonoTime>,
    pub(super) save_error: Option<io::Error>,
    /// Successful and failed commits since start.
    pub(super) saves: u64,
    pub(super) saves_failed: u64,
}

impl<L> Lane<L> {
    pub(super) fn serves(&self, iface: IfaceName) -> bool {
        self.iface == iface && !self.pools.is_empty()
    }

    pub(super) fn new(iface: IfaceName, pools: Vec<Pool<L>>) -> Self {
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

    pub(super) fn restore<S: LeaseStore + ?Sized>(&mut self, store: &mut S) -> io::Result<()> {
        self.detached = load_leases(store, &self.iface, &mut self.pools)?;
        self.prune(MonoTime::default());
        Ok(())
    }

    /// Drop expired slot contents and cache the next expiry. Recompute only
    /// when the table changes, never by scanning the slots on every poll.
    pub(super) fn prune(&mut self, now: MonoTime) {
        self.names.prune(&self.pools, now);
        self.expiry = self
            .pools
            .iter_mut()
            .filter_map(|pool| pool.prune_expired(now))
            .chain(self.detached.iter().map(|lease| lease.lifetime))
            .min_by_key(|expiry| expiry.remaining(now));
    }

    /// A failed save takes precedence over an already expired deadline.
    pub(super) fn maintenance_in(&self, now: MonoTime) -> Option<Duration> {
        self.retry_in(now).or_else(|| {
            if self.pools.iter().any(|pool| !pool.pending.is_empty()) {
                Some(Duration::ZERO)
            } else {
                self.expiry.map(|expiry| expiry.remaining(now))
            }
        })
    }

    /// Time until a failed commit should be retried, if one failed.
    pub(super) fn retry_in(&self, now: MonoTime) -> Option<Duration> {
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
    pub(super) fn commit_leases<S: LeaseStore + ?Sized>(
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

    pub(super) fn handle<S: LeaseStore + ?Sized>(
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
        let (pool, request) = protocol::route(&mut self.pools, pkt, origin, now)?;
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
