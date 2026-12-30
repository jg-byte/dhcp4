// SPDX-License-Identifier: GPL-3.0-only

//! Translate allocator state to durable records and restore grants under current policy.

use std::collections::btree_map::Entry;
use std::net::Ipv4Addr;
use std::time::Duration;

use super::transaction::Staged;
use super::{
    Client, DECLINE_QUARANTINE, Lease, LeaseChange, LeaseEvent, LeaseRecord, LeaseState, Lifetime,
    MonoTime, Pool,
};
use crate::lease::MAX_LEASE_SECS;

/// A saved binding or decline.
#[derive(Clone, Debug)]
pub(super) struct Claim {
    client: Option<Client>,
    pub(super) lifetime: Lifetime,
}

impl Lease {
    pub(super) fn durable_lifetime(&self) -> Option<Lifetime> {
        match self {
            Self::Bound(b) | Self::Retired(b) => Some(b.lifetime),
            Self::Quarantined(lifetime) => Some(*lifetime),
            Self::Free | Self::Offered(_) | Self::Probing(_) => None,
        }
    }
}

impl LeaseRecord {
    /// Expired claims are absent from snapshots and become deletes in a batch.
    pub(super) fn live(
        address: Ipv4Addr,
        state: &LeaseState,
        lifetime: Lifetime,
        now: MonoTime,
    ) -> Option<Self> {
        let remaining = lifetime.remaining(now);
        (!remaining.is_zero()).then_some(Self {
            address,
            state: *state,
            remaining,
        })
    }
}

impl Claim {
    pub(super) fn new(client: Option<&Client>, remaining: Duration, now: MonoTime) -> Self {
        let limit = if client.is_some() {
            Duration::from_secs(u64::from(MAX_LEASE_SECS))
        } else {
            DECLINE_QUARANTINE
        };
        Self {
            client: client.copied(),
            lifetime: Lifetime::new(now, remaining.min(limit)),
        }
    }

    pub(super) fn held_by(&self, client: &Client, now: MonoTime) -> bool {
        !self.lifetime.passed(now)
            && self
                .client
                .as_ref()
                .is_some_and(|owner| owner.key() == client.key())
    }
}

impl<L> Pool<L> {
    /// Queue deletions without losing the storage keys needed for a retry.
    pub(super) fn mark_expired(&mut self, now: MonoTime) {
        let slots = self.slots.iter().enumerate();
        for (index, slot) in slots {
            if slot.lease.durable_lifetime().is_some_and(|t| t.passed(now)) {
                self.pending.insert(self.ip_of(index));
            }
        }
        for (&ip, claim) in &self.withdrawn {
            if claim.lifetime.passed(now) {
                self.pending.insert(ip);
            }
        }
    }

    /// Drop expired claims and find the next durable deadline in the same pass.
    pub(super) fn prune_expired(&mut self, now: MonoTime) -> Option<Lifetime> {
        let mut next = None;
        let mut keep = |lifetime: Lifetime| {
            let remaining = lifetime.remaining(now);
            if remaining.is_zero() {
                return false;
            }
            if next.is_none_or(|t: Lifetime| remaining < t.remaining(now)) {
                next = Some(lifetime);
            }
            true
        };
        for slot in &mut self.slots {
            if let Some(lifetime) = slot.lease.durable_lifetime()
                && !keep(lifetime)
            {
                slot.lease = Lease::Free;
            }
        }
        self.withdrawn.retain(|_, claim| keep(claim.lifetime));
        next
    }

    fn slot_record(address: Ipv4Addr, lease: &Lease, now: MonoTime) -> Option<LeaseRecord> {
        let lifetime = lease.durable_lifetime()?;
        let state = match lease {
            Lease::Bound(b) => LeaseState::Bound(b.client),
            Lease::Retired(b) => LeaseState::Retired(b.client),
            Lease::Quarantined(_) => LeaseState::Quarantined,
            _ => return None,
        };
        LeaseRecord::live(address, &state, lifetime, now)
    }

    fn withdrawn_record(address: Ipv4Addr, claim: &Claim, now: MonoTime) -> Option<LeaseRecord> {
        let state = claim
            .client
            .map_or(LeaseState::Quarantined, LeaseState::Retired);
        LeaseRecord::live(address, &state, claim.lifetime, now)
    }

    pub(super) fn records(&self, now: MonoTime) -> impl Iterator<Item = LeaseRecord> + '_ {
        self.records_with(now, None)
    }

    pub(super) fn records_with<'a>(
        &'a self,
        now: MonoTime,
        staged: Option<&'a Staged>,
    ) -> impl Iterator<Item = LeaseRecord> + 'a {
        // Legacy files encode precedence through order. Current bindings win
        // over displaced addresses for the same client even after rollback.
        let slots = |retired| {
            (0..self.slots.len()).filter_map(move |i| {
                let ip = self.ip_of(i);
                let lease = staged
                    .and_then(|s| s.get(ip))
                    .unwrap_or(&self.slots[i].lease);
                if matches!(lease, Lease::Retired(_)) == retired {
                    Self::slot_record(ip, lease, now)
                } else {
                    None
                }
            })
        };
        slots(false)
            .chain(slots(true))
            .chain(self.withdrawn.iter().filter_map(move |(&ip, claim)| {
                if staged.is_some_and(|s| s.get(ip).is_some()) {
                    return None;
                }
                Self::withdrawn_record(ip, claim, now)
            }))
    }

    pub(super) fn record(&self, ip: Ipv4Addr, now: MonoTime) -> Option<LeaseRecord> {
        match self.index_of(ip) {
            Some(i) => Self::slot_record(ip, &self.slots[i].lease, now),
            None => Self::withdrawn_record(ip, self.withdrawn.get(&ip)?, now),
        }
    }

    pub(super) fn changes<'a>(
        &'a self,
        now: MonoTime,
        staged: &'a Staged,
    ) -> impl Iterator<Item = LeaseChange> + 'a {
        self.pending.iter().map(move |&ip| {
            let record = match staged.get(ip) {
                Some(lease) => Self::slot_record(ip, lease, now),
                None => self.record(ip, now),
            };
            record.map_or(LeaseChange::Delete(ip), LeaseChange::Upsert)
        })
    }

    /// Append active bindings and quarantines into `out`.
    pub fn append_leases_into(&self, now: MonoTime, out: &mut String) {
        for record in self.records(now) {
            record.append(out);
        }
    }

    /// Write active bindings and quarantines into `out`
    /// (clearing `out` first so callers can reuse a single allocation).
    ///
    /// Each entry stores the time left, not a wall-clock expiry, so reading it
    /// back does not depend on the wall clock.
    pub fn dump_leases_into(&self, now: MonoTime, out: &mut String) {
        out.clear();
        self.append_leases_into(now, out);
    }

    /// Snapshot active bindings and quarantines.
    #[must_use]
    pub fn dump_leases(&self, now: MonoTime) -> String {
        let mut out = String::new();
        self.dump_leases_into(now, &mut out);
        out
    }

    pub(super) fn can_restore(&self, ip: Ipv4Addr) -> bool {
        ip != self.cfg.server_id.get() && self.cfg.subnet.cidr().contains_host(ip)
    }

    /// A policy change cannot revoke time already granted to a client.
    pub(super) fn restore_claim(&mut self, ip: Ipv4Addr, claim: Claim, now: MonoTime) -> bool {
        if !self.can_restore(ip) {
            return false;
        }
        if claim.lifetime.passed(now) {
            self.pending.insert(ip);
            return false;
        }
        // A reservation can be absent at the next startup.
        // Keep the claim without adding the address to the allocation policy.
        let Some(idx) = self.index_of(ip) else {
            let Entry::Vacant(entry) = self.withdrawn.entry(ip) else {
                return false;
            };
            entry.insert(claim);
            return true;
        };
        let Some(client) = &claim.client else {
            if self.slots[idx].active(now) != Lease::Free {
                return false;
            }
            self.slots[idx].lease = Lease::Quarantined(claim.lifetime);
            return true;
        };
        let eligible = self
            .reserved_ip_for_mac(client.mac)
            .is_none_or(|reserved| reserved == ip)
            && self.find_client(client, now).is_none();
        self.slots[idx]
            .on(
                LeaseEvent::Restore {
                    client,
                    lifetime: claim.lifetime,
                    eligible,
                },
                now,
            )
            .is_some()
    }

    pub(super) fn restore_record(&mut self, record: &LeaseRecord, now: MonoTime) -> bool {
        self.restore_claim(
            record.address,
            Claim::new(record.state.owner(), record.remaining, now),
            now,
        )
    }

    /// Reload persisted `MAC IP REMAINING_SECS` lines into monotonic time at `now`.
    ///
    /// Count bindings and quarantines. Keep outstanding in-subnet claims even
    /// if their reservation was removed. Ignore malformed or expired entries,
    /// addresses on other subnets and repeated claims on the same IP.
    pub fn load_leases(&mut self, text: &str, now: MonoTime) -> usize {
        self.load_leases_aged(text, now, Duration::ZERO)
    }

    /// Restore a snapshot taken `age` ago on the same boot.
    pub fn load_leases_aged(&mut self, text: &str, now: MonoTime, age: Duration) -> usize {
        self.withdrawn
            .retain(|_, claim| !claim.lifetime.passed(now));
        LeaseRecord::parse_snapshot(text, age)
            .filter(|record| self.restore_record(record, now))
            .count()
    }
}
