// SPDX-License-Identifier: GPL-3.0-only

//! Monotonic-TTL lease table persistence (`MAC IP REMAINING_SECS [HEX_CLIENT_ID]`).

use std::collections::btree_map::Entry;
use std::net::Ipv4Addr;
use std::num::NonZeroU64;
use std::time::Duration;

use crate::lease::MAX_LEASE_SECS;
use crate::wire::{ClientId, parse_mac};

use super::clock::whole_secs_rounded_up;
use super::{
    Binding, Client, DECLINE_QUARANTINE, Lease, LeaseEvent, Lifetime, MonoTime, Pool,
    is_valid_subnet_host,
};

/// A saved binding or decline. A name is never part of a saved claim.
#[derive(Clone, Debug)]
pub(super) struct Claim {
    client: Option<Client>,
    pub(super) lifetime: Lifetime,
}

impl From<&Binding> for Claim {
    fn from(binding: &Binding) -> Self {
        Self {
            client: Some(binding.client),
            lifetime: binding.lifetime,
        }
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

    fn parse(line: &str, now: MonoTime, age: Duration) -> Option<(Ipv4Addr, Self)> {
        let mut fields = line.split_whitespace();
        let owner = fields.next()?;
        let ip = fields.next()?.parse().ok()?;
        let seconds: NonZeroU64 = fields.next()?.parse().ok()?;
        let client = if owner == "declined" {
            None
        } else {
            let mac = parse_mac(owner).ok()?;
            let id = match fields.next() {
                Some(hex) => Some(ClientId::from_hex(hex)?),
                None => None,
            };
            Some(Client { mac, id })
        };
        if fields.next().is_some() {
            return None;
        }
        let remaining = Duration::from_secs(seconds.get()).saturating_sub(age);
        Some((ip, Self::new(client.as_ref(), remaining, now)))
    }

    fn append(&self, out: &mut String, ip: Ipv4Addr, now: MonoTime) {
        use std::fmt::Write as _;
        let remaining = whole_secs_rounded_up(self.lifetime.remaining(now));
        if remaining == 0 {
            return;
        }
        let Some(client) = &self.client else {
            let _ = writeln!(out, "declined {ip} {remaining}");
            return;
        };
        let mac = client.mac;
        let _ = write!(
            out,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} {ip} {remaining}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        if let Some(id) = &client.id {
            out.push(' ');
            for byte in id.as_bytes() {
                let _ = write!(out, "{byte:02x}");
            }
        }
        out.push('\n');
    }
}

impl<L> Pool<L> {
    /// Append active bindings and quarantines into `out`.
    pub fn append_leases_into(&self, now: MonoTime, out: &mut String) {
        // Current bindings must win over older addresses for the same client.
        for (i, slot) in self.slots.iter().enumerate() {
            let claim = match &slot.lease {
                Lease::Bound(b) => Claim::from(b),
                Lease::Quarantined(lifetime) => Claim {
                    client: None,
                    lifetime: *lifetime,
                },
                _ => continue,
            };
            claim.append(out, self.ip_of(i), now);
        }
        for (i, slot) in self.slots.iter().enumerate() {
            if let Lease::Retired(b) = &slot.lease {
                Claim::from(b).append(out, self.ip_of(i), now);
            }
        }
        for (&ip, claim) in &self.withdrawn {
            claim.append(out, ip, now);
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

    /// A policy change cannot revoke time already granted to a client.
    pub(super) fn restore_claim(&mut self, ip: Ipv4Addr, claim: Claim, now: MonoTime) -> bool {
        let server = self.cfg.server_id.get();
        if ip == server || !is_valid_subnet_host(ip, server, self.cfg.subnet_mask) {
            return false;
        }
        if claim.lifetime.passed(now) {
            self.dirty = true;
            return false;
        }
        // A runtime-only reservation can be absent at the next startup.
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
        let mut loaded = 0;
        for (ip, claim) in text.lines().filter_map(|line| Claim::parse(line, now, age)) {
            if self.restore_claim(ip, claim, now) {
                loaded += 1;
            }
        }
        loaded
    }
}
