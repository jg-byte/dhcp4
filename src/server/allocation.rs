// SPDX-License-Identifier: GPL-3.0-only

//! Lease transitions, reservations and next-fit allocation within one pool.

use std::net::Ipv4Addr;

use super::transaction::Target;
use super::{
    Allocation, Assign, Binding, Client, DECLINE_QUARANTINE, Lease, LeaseEvent, Lifetime, MonoTime,
    OFFER_HOLD, PROBE_HOLD, Pool, Probe, ProbeId, ProbeOutcome, Slot,
};

impl Slot {
    pub(super) const FREE: Self = Self {
        dynamic: true,
        lease: Lease::Free,
        reserved_for: None,
    };

    pub(super) fn active(&self, now: MonoTime) -> Lease {
        match self.lease {
            Lease::Probing(Probe { binding: b, .. })
            | Lease::Offered(b)
            | Lease::Bound(b)
            | Lease::Retired(b)
                if b.lifetime.passed(now) =>
            {
                Lease::Free
            }
            Lease::Quarantined(lifetime) if lifetime.passed(now) => Lease::Free,
            lease => lease,
        }
    }

    pub(super) fn is_reserved_owner(&self, client: &Client) -> bool {
        self.reserved_for == Some(client.mac)
    }

    /// Whether the slot was offered or bound to `client`: an address the client
    /// has been told about.
    pub(super) fn held_by(&self, client: &Client, now: MonoTime) -> bool {
        matches!(self.active(now), Lease::Offered(b) | Lease::Bound(b) if b.is(client))
    }

    /// Whether `client` has the slot in any way: held, or being probed for it.
    /// A client claims at most one slot.
    pub(super) fn claimed_by(&self, client: &Client, now: MonoTime) -> bool {
        matches!(
            self.active(now),
            Lease::Probing(Probe { binding: b, .. }) | Lease::Offered(b) | Lease::Bound(b)
                if b.is(client)
        )
    }

    pub(super) fn assignable(&self) -> bool {
        self.dynamic || self.reserved_for.is_some()
    }

    pub(super) fn open_to(&self, client: &Client) -> bool {
        self.reserved_for
            .map_or(self.dynamic, |mac| mac == client.mac)
    }

    /// Guard: `client` may take over or extend the slot `holder` has: it is the
    /// holder, or reclaims the slot reserved for its hardware address.
    fn may_take(&self, holder: &Binding, client: &Client) -> bool {
        self.open_to(client) && (holder.is(client) || self.is_reserved_owner(client))
    }

    /// Apply `event` at `now` atomically. Success returns the state reached; an
    /// event with no transition from the current state, or whose guard fails,
    /// is refused and changes nothing.
    pub(super) fn on(&mut self, event: LeaseEvent<'_>, now: MonoTime) -> Option<Lease> {
        let next = self.transition(event, now)?;
        self.lease = next;
        Some(next)
    }

    /// Validate the transition without making it observable.
    pub(super) fn transition(&self, event: LeaseEvent<'_>, now: MonoTime) -> Option<Lease> {
        use Lease::{Bound, Free, Offered, Probing, Quarantined, Retired};
        // `LeaseEvent::Probe` is spelled out: `Probe` is what `Probing` holds.
        use LeaseEvent::{Bind, Decline, Offer, ProbeFinished, Release, Restore, Supersede};

        let current = self.active(now);
        let bind = |client: &Client, lifetime| Binding {
            client: *client,
            lifetime,
        };
        let offer_hold = Lifetime::new(now, OFFER_HOLD);
        Some(match (current, event) {
            (Free, Offer(c)) if self.open_to(c) => Offered(bind(c, offer_hold)),
            (Free, LeaseEvent::Probe { client: c, id }) if self.open_to(c) => Probing(Probe {
                binding: bind(c, Lifetime::new(now, PROBE_HOLD)),
                id,
            }),
            (
                Free,
                Restore {
                    client,
                    lifetime,
                    eligible,
                },
            ) => {
                let binding = bind(client, lifetime);
                if eligible && self.open_to(client) {
                    Bound(binding)
                } else {
                    Retired(binding)
                }
            }
            (Free, Bind(c, lifetime)) if self.open_to(c) => Bound(bind(c, lifetime)),
            (Offered(b), Bind(c, lifetime)) if self.may_take(&b, c) => Bound(bind(c, lifetime)),
            (Bound(b), Bind(c, lifetime)) if self.may_take(&b, c) => {
                // A shorter renewal ACK may be lost. Keep the address until
                // both the old and the newly advertised lease have expired.
                let until = if b.lifetime.remaining(now) > lifetime.remaining(now) {
                    b.lifetime
                } else {
                    lifetime
                };
                Bound(bind(c, until))
            }
            // A held address needs no probe: it is offered again as it is.
            (Offered(b) | Bound(b), Offer(c) | LeaseEvent::Probe { client: c, .. })
                if self.may_take(&b, c) =>
            {
                current
            }
            // An outcome counts only for the probe it names.
            (Probing(p), ProbeFinished { id, outcome }) if p.id == id => match outcome {
                ProbeOutcome::NoConflict => Offered(bind(&p.binding.client, offer_hold)),
                ProbeOutcome::Conflict => Quarantined(Lifetime::new(now, DECLINE_QUARANTINE)),
                ProbeOutcome::Failed => Free,
            },
            (Offered(b) | Bound(b), Decline(c)) if b.is(c) => {
                Quarantined(Lifetime::new(now, DECLINE_QUARANTINE))
            }
            (Probing(Probe { binding: b, .. }) | Offered(b) | Bound(b), Supersede(c))
            | (Bound(b) | Retired(b), Release(c))
                if b.is(c) =>
            {
                Free
            }
            _ => return None,
        })
    }
}

impl Assign {
    /// The event that claims an address for `client`, naming the probe it
    /// would start `id`.
    fn event(self, client: &Client, id: ProbeId) -> LeaseEvent<'_> {
        match self {
            Self::Directly => LeaseEvent::Offer(client),
            Self::AfterProbe => LeaseEvent::Probe { client, id },
        }
    }
}

impl<L> Pool<L> {
    pub(super) fn ip_of(&self, index: usize) -> Ipv4Addr {
        if let Some(i) = index.checked_sub(self.slots.len() - self.extra_reserved.len()) {
            return self.extra_reserved[i];
        }
        let offset = u32::try_from(index).unwrap_or(0);
        Ipv4Addr::from(self.start_u32.saturating_add(offset))
    }

    pub(super) fn index_of(&self, ip: Ipv4Addr) -> Option<usize> {
        let v = u32::from(ip);
        if (self.start_u32..=u32::from(self.cfg.pool_end.get())).contains(&v) {
            return usize::try_from(v - self.start_u32).ok();
        }
        self.extra_reserved
            .iter()
            .position(|&addr| addr == ip)
            .map(|i| self.slots.len() - self.extra_reserved.len() + i)
    }

    pub(super) fn reserved_ip_for_mac(&self, mac: [u8; 6]) -> Option<Ipv4Addr> {
        self.cfg
            .reservations
            .iter()
            .find(|entry| entry.mac.get() == mac)
            .map(|entry| entry.ip.get())
    }

    pub(super) fn find_client(&self, client: &Client, now: MonoTime) -> Option<usize> {
        self.slots.iter().position(|s| s.claimed_by(client, now))
    }

    /// Claim slot `idx` for `client` as `assign` says. The state reached says
    /// how to answer: probe a slot now held for probing, under a fresh ID;
    /// offer one offered or bound. `None` if the transition is refused,
    /// including for a slot already being probed (a repeated DISCOVER waits
    /// for that probe).
    fn claim_slot(
        &mut self,
        idx: usize,
        client: &Client,
        now: MonoTime,
        assign: Assign,
    ) -> Option<Allocation> {
        let ip = self.ip_of(idx);
        let id = self.next_probe;
        // A new offer can reuse an expired binding before timer maintenance.
        let expired = self.slots[idx]
            .lease
            .durable_lifetime()
            .is_some_and(|t| t.passed(now));
        let allocated = self.slots[idx].on(assign.event(client, id), now)?;
        if expired {
            self.pending.insert(ip);
        }
        Some(match allocated {
            Lease::Probing(_) => {
                // A 64-bit probe ID cannot realistically wrap within one run.
                self.next_probe = ProbeId(id.0.saturating_add(1));
                Allocation::Probe(ip, id)
            }
            _ => Allocation::Offer(ip),
        })
    }

    pub(super) fn allocation_failed(&mut self) {
        self.allocations.failures = self.allocations.failures.saturating_add(1);
    }

    pub(super) fn allocate_offer(
        &mut self,
        client: &Client,
        requested: Option<Ipv4Addr>,
        now: MonoTime,
        assign: Assign,
    ) -> Option<Allocation> {
        let reserved = self.reserved_ip_for_mac(client.mac);
        if self.cfg.reservations_only && reserved.is_none() {
            return None;
        }
        let held = self.find_client(client, now);
        if let Some(idx) = held.or_else(|| reserved.and_then(|ip| self.index_of(ip))) {
            if reserved.is_some_and(|ip| self.ip_of(idx) != ip) {
                self.allocation_failed();
                return None;
            }
            // Repeated DISCOVERs await the original probe.
            if held.is_some() && matches!(self.slots[idx].active(now), Lease::Probing(_)) {
                return None;
            }
            let result = self.claim_slot(idx, client, now, assign);
            if result.is_none() {
                self.allocation_failed();
            }
            return result;
        }
        if let Some(req_ip) = requested
            && let Some(idx) = self.index_of(req_ip)
            && let Some(allocation) = self.claim_slot(idx, client, now, assign)
        {
            return Some(allocation);
        }
        // Next fit. In an exhausted pool each slot is examined once.
        let n = self.slots.len();
        for step in 0..n {
            let idx = (self.next_free + step) % n;
            if let Some(allocation) = self.claim_slot(idx, client, now, assign) {
                self.next_free = (idx + 1) % n;
                return Some(allocation);
            }
        }
        self.allocations.exhaustions = self.allocations.exhaustions.saturating_add(1);
        self.allocation_failed();
        None
    }

    #[cfg(test)]
    pub(super) fn commit(&mut self, client: &Client, ip: Ipv4Addr, now: MonoTime) -> bool {
        self.bind_to(client, ip, now, Target::Live)
    }

    pub(super) fn bind_to(
        &mut self,
        client: &Client,
        ip: Ipv4Addr,
        now: MonoTime,
        mut target: Target<'_>,
    ) -> bool {
        let mac = client.mac;
        if self
            .reserved_ip_for_mac(mac)
            .is_some_and(|reserved| reserved != ip)
        {
            return false;
        }
        let Some(idx) = self.index_of(ip) else {
            return false;
        };
        let lifetime = Lifetime::new(now, self.cfg.lease_duration());
        let Some(bound) = self.slots[idx].transition(LeaseEvent::Bind(client, lifetime), now)
        else {
            return false;
        };
        for i in 0..self.slots.len() {
            if i != idx
                && let Some(next) = self.slots[i].transition(LeaseEvent::Supersede(client), now)
            {
                target.set(self, i, &next);
            }
        }
        target.set(self, idx, &bound);
        true
    }

    #[cfg(test)]
    pub(super) fn release(&mut self, client: &Client, ip: Ipv4Addr, now: MonoTime) {
        self.release_to(client, ip, now, Target::Live);
    }

    pub(super) fn release_to(
        &mut self,
        client: &Client,
        ip: Ipv4Addr,
        now: MonoTime,
        mut target: Target<'_>,
    ) {
        if let Some(idx) = self.index_of(ip) {
            if let Some(next) = self.slots[idx].transition(LeaseEvent::Release(client), now) {
                target.set(self, idx, &next);
            }
        } else if self
            .withdrawn
            .get(&ip)
            .is_some_and(|claim| claim.held_by(client, now))
        {
            target.release_withdrawn(self, ip);
        }
    }

    #[cfg(test)]
    pub(super) fn decline(&mut self, client: &Client, ip: Ipv4Addr, now: MonoTime) -> bool {
        self.decline_to(client, ip, now, Target::Live)
    }

    /// Quarantine a declined IP only if `client` currently holds a live `Offered`
    /// or `Bound` slot for it (RFC 2131 Section 4.3.3). A host cannot quarantine
    /// addresses it was never given, so it cannot drain the pool this way under
    /// its own identity. Client identities are not authenticated, though: a
    /// host that impersonates a client's identifier or hardware address can
    /// still decline that client's lease.
    pub(super) fn decline_to(
        &mut self,
        client: &Client,
        ip: Ipv4Addr,
        now: MonoTime,
        mut target: Target<'_>,
    ) -> bool {
        let Some(idx) = self.index_of(ip) else {
            return false;
        };
        let Some(next) = self.slots[idx].transition(LeaseEvent::Decline(client), now) else {
            return false;
        };
        target.set(self, idx, &next);
        true
    }
}
